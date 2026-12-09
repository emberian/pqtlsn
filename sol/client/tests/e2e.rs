//! sol-pqtlsn end to end in LiteSVM: the program built for SBF v3 (`cargo-build-sbf --arch v3` in
//! `sol/program`, or `SOL_PQTLSN_SO`), a DREGG-shaped Token-2022 mint, three seats with real Jorts
//! Everyday80 keys (threshold 2), and canned sessions sealed with real ChaCha20-Poly1305.
//! Measures compute units and transaction bytes per instruction and per response size, and
//! refutes the program on the plan's attacks.

use litesvm::LiteSVM;
use pqtlsn_crypto::{jorts::JortsKey, keccak::Keccak256};
use pqtlsn_sol_client::{canned, dregg_mint, program_data, stream_txs, token, token_2022, ConfigParams, Ix, StreamTx, STREAM_DATA};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::digest;
use pqtlsn_sol_wire::records::{commitment, RESPONSE_DOMAIN};
use pqtlsn_sol_wire::release::SeatRelease;
use pqtlsn_sol_wire::statement::{Statement, ENGINE_ASYMMETRIC_SHARED};
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::path::PathBuf;
use std::sync::OnceLock;

const GENESIS: [u8; 32] = [7; 32];
const SERVER_NAME: &[u8] = b"api.example.com";
const SPKI: [u8; 32] = [0x5a; 32];
const TEMPLATE: [u8; 32] = [0x7e; 32];
const FEE: u64 = 1_000_000;
const BOND: u64 = 500_000;
const START_UNIX: i64 = 1_796_800_000;
const CONFIG: ConfigParams = ConfigParams { seats_bps: 1_000, burn_bps: 500, opener_reward: 10_000 };
const CLAIM_WINDOW: u64 = 300;
const SEAT_EXPIRY: u64 = 1_000_000;

/// What the prover receives from a fee for an outcome that pays it (bond excluded): the opener's
/// reward and its share of the rest.
fn prover_share(fee: u64) -> u64 {
    let rest = fee - CONFIG.opener_reward;
    CONFIG.opener_reward + rest - rest / 10 - rest / 20
}

/// Lamports a transaction of `signatures` signatures costs its fee payer.
const fn tx_fee(signatures: u64) -> u64 {
    5_000 * signatures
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
    server: Address,
    server_id: [u8; 32],
    requester_token: Address,
    prover_token: Address,
    opener_token: Address,
    meter: Meter,
    last_logs: Vec<String>,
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
    /// The program loaded (with no upgrade authority, as LiteSVM loads it), accounts funded,
    /// nothing configured.
    fn unconfigured() -> Self {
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
        let set = ix.pdas.seat_set(&payer.pubkey(), 1);
        let server = ix.pdas.server(&server_id);
        World {
            svm,
            program,
            ix,
            payer,
            requester,
            prover,
            seat_owners,
            set,
            server,
            server_id,
            requester_token,
            prover_token,
            opener_token,
            meter: Meter::default(),
            last_logs: Vec::new(),
        }
    }

    /// Name `auth` as the program's upgrade authority in its ProgramData account.
    fn set_upgrade_authority(&mut self, auth: Option<Address>) {
        let pd = program_data(&self.program);
        let mut a = self.svm.get_account(&pd).unwrap();
        a.data[12] = u8::from(auth.is_some());
        a.data[13..45].copy_from_slice(&auth.map_or([0; 32], |x| x.to_bytes()));
        self.svm.set_account(pd, a).unwrap();
    }

    fn new() -> Self {
        let mut w = Self::unconfigured();
        let (p, opener_token, server_id) = (w.payer.pubkey(), w.opener_token, w.server_id);
        w.set_upgrade_authority(Some(p));
        w.send("init_config", &[w.ix.init_config(p, &CONFIG)], &[]).unwrap();
        let tokens = w.balance(&opener_token);
        w.send("register_server", &[w.ix.register_server(p, SERVER_NAME, &SPKI, &server_id)], &[]).unwrap();
        assert_eq!(w.balance(&opener_token), tokens, "registration costs rent, no fee");
        let seats: Vec<(Address, [u8; 40], u64)> = (0..3).map(|k| (w.seat_owners[k].pubkey(), seat_keys()[k].public_key(), SEAT_EXPIRY)).collect();
        w.send("create_seat_set", &[w.ix.create_seat_set(p, 1, &GENESIS, 2, &seats)], &[]).unwrap();
        for k in 0..3 {
            let owner = w.seat_owners[k].insecure_clone();
            let t = token_acct(&mut w.svm, &owner.pubkey(), 1_000_000);
            w.send("deposit_stake", &[w.ix.deposit_stake(owner.pubkey(), w.set, t, k as u8, 1_000_000)], &[&owner]).unwrap();
        }
        w
    }

    fn send(&mut self, label: &str, ixs: &[Instruction], extra: &[&Keypair]) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000)];
        all.extend_from_slice(ixs);
        let mut signers: Vec<&Keypair> = vec![&self.payer];
        signers.extend_from_slice(extra);
        let tx = Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &signers, self.svm.latest_blockhash());
        let bytes = wincode::serialize(&tx).unwrap().len();
        assert!(bytes <= 1232, "{label}: {bytes} B exceeds 1,232 B");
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

    fn create_request(&mut self, nonce: u64, query: &Query, require_auth: bool) -> Address {
        self.create_request_with(nonce, query, require_auth, 2_000, CLAIM_WINDOW)
    }

    /// A claimed request with its deadline `deadline_in` slots from now and the given claim window.
    fn create_request_with(&mut self, nonce: u64, query: &Query, require_auth: bool, deadline_in: u64, claim_window: u64) -> Address {
        let (slot, _) = self.now();
        let r = self.requester.insecure_clone();
        let ix = self.ix.create_request(
            self.payer.pubkey(),
            r.pubkey(),
            self.requester_token,
            self.server,
            self.set,
            nonce,
            FEE,
            BOND,
            slot + deadline_in,
            require_auth,
            &TEMPLATE,
            b"https://api.example.com/v1/price?symbol=DREGG",
            claim_window,
            query,
        );
        self.send("create_request", &[ix], &[&r]).unwrap();
        let req = self.ix.pdas.request(&r.pubkey(), nonce);
        let p = self.prover.insecure_clone();
        self.send("claim", &[self.ix.claim(p.pubkey(), req, self.prover_token)], &[&p]).unwrap();
        // The next slot: `SlotHashes` now holds the claim's slot, which dates the session.
        self.svm.warp_to_slot(self.now().0 + 1);
        req
    }

    /// The slot before the current one and its hash, as `SlotHashes` holds it (a validator's
    /// newest entry; this world set its clock directly, so the sysvar also holds a genesis entry
    /// at a higher slot).
    fn dating_slot(&self) -> (u64, [u8; 32]) {
        let slot = self.now().0 - 1;
        (
            slot,
            pqtlsn_sol_wire::slots::hash_of(&self.data(&Address::new_from_array(pqtlsn_sol_wire::slots::ID)), slot)
                .expect("the previous slot is hashed"),
        )
    }

    fn context(&self, req: Address) -> canned::Context {
        canned::Context {
            program_id: self.program.to_bytes(),
            genesis: GENESIS,
            request_account: req.to_bytes(),
            submitter: self.prover.pubkey().to_bytes(),
            server_id: self.server_id,
            template: TEMPLATE,
            seats: 3,
            threshold: 2,
            time_unix: self.now().1 as u64,
            slot: self.dating_slot().0,
            slot_hash: self.dating_slot().1,
        }
    }

    fn commit(&mut self, req: Address, s: &canned::Session) -> Result<u64, String> {
        let p = self.prover.insecure_clone();
        let ix = self.ix.commit(p.pubkey(), req, self.set, &s.statement.to_bytes(), &s.resp_commit, s.records.len() as u32, &s.pad, &s.salt);
        self.send("commit", &[ix], &[&p])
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

    fn stream_tx(&mut self, req: Address, tx: &StreamTx) -> Result<u64, String> {
        let ix = self.ix.stream(self.payer.pubkey(), req, tx);
        self.send("stream", &[ix], &[])
    }

    fn stream(&mut self, req: Address, records: &[Vec<u8>]) -> Result<(), String> {
        for tx in stream_txs(records, STREAM_DATA) {
            self.stream_tx(req, &tx)?;
        }
        Ok(())
    }

    fn settle(&mut self, req: Address) -> Result<u64, String> {
        let ix = self.ix.settle(req, self.set, self.prover_token, self.requester_token);
        self.send("settle", &[ix], &[])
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
    let req = w.create_request(nonce, &q, true);
    let sats = [nonce as u8 ^ 0x5c; 32];
    let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, nonce as u32 * 2).unwrap();
    w.release(req, &s, 2, nonce as u32 * 2).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    w.stream(req, &s.records).unwrap();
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
        let (n, cu, max_b) = w.meter.total("stream");
        let (_, cu_rel, b_rel) = w.meter.total("release");
        let (_, cu_c, b_c) = w.meter.total("commit");
        report.push(format!(
            "response {:>6} B (body {:>5}, {} records): commit {} CU {} B | release x2 {} CU (max {} B/tx; the second reconstructs) | stream {} tx {} CU (max {} B/tx), {:.1} CU/B",
            resp.len(), body.len(), spec_records(&spec), cu_c, b_c, cu_rel, b_rel, n, cu, max_b, cu as f64 / resp.len() as f64
        ));
        // Settlement: prover gets fee less seats and burn shares plus its bond back.
        let before_p = w.balance(&w.prover_token);
        w.settle(req).unwrap();
        assert_eq!(w.balance(&w.prover_token) - before_p, prover_share(FEE) + BOND);
        let r = w.requester.insecure_clone();
        // sol-review F8d: a token sent to the escrow after settlement does not strand the request.
        let escrow = w.ix.pdas.escrow(&req);
        let mut e = w.svm.get_account(&escrow).unwrap();
        let dust = u64::from_le_bytes(e.data[64..72].try_into().unwrap()) + 7;
        e.data[64..72].copy_from_slice(&dust.to_le_bytes());
        w.svm.set_account(escrow, e).unwrap();
        let before_r = w.balance(&w.requester_token);
        let rent = w.lamports(&req) + w.lamports(&escrow);
        let (before_payer, before_requester) = (w.lamports(&w.payer.pubkey()), w.lamports(&r.pubkey()));
        w.send("close", &[w.ix.close_request(r.pubkey(), req, w.requester_token, w.payer.pubkey())], &[&r]).unwrap();
        assert_eq!(w.balance(&w.requester_token) - before_r, dust, "the escrow's residue swept to the requester");
        assert!(w.svm.get_account(&req).is_none_or(|a| a.lamports == 0));
        assert_eq!(w.lamports(&w.payer.pubkey()) + tx_fee(2), before_payer + rent, "the rent back to whoever paid it");
        assert_eq!(w.lamports(&r.pubkey()), before_requester);
    }
    // Seats 0 and 2 released for each of the three requests; each is owed half the seats' share.
    let set = w.data(&w.set);
    let earned = |k: usize| {
        let at = pqtlsn_sol_wire::account::seats::seat(k) + pqtlsn_sol_wire::account::seats::EARNED;
        u64::from_le_bytes(set[at..at + 8].try_into().unwrap())
    };
    let seats = (FEE - CONFIG.opener_reward) / 10;
    assert_eq!((earned(0), earned(1), earned(2)), (3 * seats / 2, 0, 3 * seats / 2));
    for r in &report {
        println!("{r}");
    }
    for (label, cu, b) in w.meter.rows.iter().take(0) {
        println!("{label} {cu} {b}");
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

/// A full session up to (and including) the release; returns the request and the session.
fn up_to_release(w: &mut World, nonce: u64, spec: &canned::Spec) -> (Address, canned::Session) {
    let req = w.create_request(nonce, &price_query(), true);
    let sats = [0x33 ^ nonce as u8; 32];
    let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 100 + nonce as u32).unwrap();
    w.release(req, &s, 1, 100 + nonce as u32).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    (req, s)
}

/// sol-review F3: no opener lock, every stream transaction checked against the commitment. A
/// forged chunk, swapped records, or records re-encrypted under the now public key fail their
/// transaction wherever they come, progress made before them stands, and anyone (here a stranger
/// paying its own transactions) carries the stream on to the end.
#[test]
fn forged_chunk_or_reordered_records_fail_their_transaction_and_progress_stands() {
    let mut w = World::new();
    let mut spec = canned::Spec::new(&http(&body_of(400)));
    spec.record_size = 200;
    let (req, s) = up_to_release(&mut w, 2, &spec);
    let honest = stream_txs(&s.records, STREAM_DATA);
    // The first record, honestly.
    let first = (1..honest.len()).find(|&i| honest[i].begin.is_some()).expect("a second record");
    for tx in &honest[..first] {
        w.stream_tx(req, tx).unwrap();
    }
    let mark = w.data(&req);
    // A flipped ciphertext byte in record 1, with the proof its forger computes: refused.
    let mut forged = s.records.clone();
    forged[1][40] ^= 1;
    let f = stream_txs(&forged, STREAM_DATA);
    assert!(w.stream_tx(req, &f[first]).is_err(), "forged chunk");
    // Records swapped: record 0 again where record 1 belongs.
    let mut swapped = s.records.clone();
    swapped.swap(0, 1);
    let g = stream_txs(&swapped, STREAM_DATA);
    assert!(w.stream_tx(req, &g[first]).is_err(), "swapped records");
    // A record re-encrypted under the public key: passes its tag, not the commitment.
    let mut reforged = s.records.clone();
    reforged[1] = canned::seal(&s.sats, 1, b"\"price\":9}}", 23, 0);
    let r = stream_txs(&reforged, STREAM_DATA);
    assert!(w.stream_tx(req, &r[first]).is_err(), "re-encrypted record");
    // The honest proof with a wrong ciphertext.
    let mut bad = honest[first].clone();
    bad.ct[0] ^= 1;
    assert!(w.stream_tx(req, &bad).is_err(), "right proof, wrong bytes");
    // The first transaction again: out of order.
    assert!(w.stream_tx(req, &honest[0]).is_err(), "replayed from record 0");
    assert_eq!(w.data(&req), mark, "no failed transaction changed the account");
    // A stranger, paying its own transactions, finishes (it gains nothing by it: the opener's
    // reward is the prover's, sol-review-3 L4).
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    for tx in &honest[first..] {
        let ix = w.ix.stream(stranger.pubkey(), req, tx);
        w.send("stream", &[ix], &[&stranger]).unwrap();
    }
    assert_eq!(w.state(&req), rq::FULFILLED);
    let (bp, bs) = (w.balance(&w.prover_token), w.balance(&w.opener_token));
    w.settle(req).unwrap();
    assert_eq!(w.balance(&w.prover_token) - bp, prover_share(FEE) + BOND, "the reward is the prover's");
    assert_eq!(w.balance(&w.opener_token), bs, "the stranger's transactions earn nothing");
}

#[test]
fn truncated_response_is_the_provers_fault() {
    let mut w = World::new();
    let mut spec = canned::Spec::new(&http(&body_of(600)));
    spec.record_size = 200;
    let req = w.create_request(3, &price_query(), true);
    let sats = [0x44; 32];
    let mut records = canned::records(&spec, &sats);
    records.pop();
    let s = canned::session(&w.context(req), sats, [3; 32], records);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 7).unwrap();
    w.release(req, &s, 1, 7).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    w.stream(req, &s.records).unwrap();
    assert_eq!(w.state(&req), rq::FAULTED);
    let before = w.balance(&w.requester_token);
    w.settle(req).unwrap();
    assert_eq!(w.balance(&w.requester_token) - before, FEE + BOND);
}

#[test]
fn a_records_bad_tag_is_the_provers_fault() {
    let mut w = World::new();
    let mut spec = canned::Spec::new(&http(&body_of(300)));
    spec.record_size = 150;
    let req = w.create_request(4, &price_query(), true);
    let sats = [0x45; 32];
    let mut records = canned::records(&spec, &sats);
    let n = records[1].len();
    records[1][n - 1] ^= 0x80; // the tag, committed that way
    let s = canned::session(&w.context(req), sats, [4; 32], records);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 8).unwrap();
    w.release(req, &s, 1, 8).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    w.stream(req, &s.records).unwrap();
    assert_eq!(w.state(&req), rq::FAULTED);
}

/// Every way an honest session's response can fail the query pays the prover and returns its bond.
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
        let req = w.create_request(nonce, &small, true);
        let sats = [0x46 ^ i as u8; 32];
        let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(&resp), &sats));
        w.commit(req, &s).unwrap();
        w.release(req, &s, 0, 9 + i as u32).unwrap();
        w.release(req, &s, 1, 9 + i as u32).unwrap();
        assert_eq!(w.state(&req), rq::RELEASED);
        w.stream(req, &s.records).unwrap();
        let d = w.data(&req);
        assert_eq!(d[rq::STATE], rq::UNANSWERED, "{name}");
        assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), code, "{name}");
        let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
        w.settle(req).unwrap();
        assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (prover_share(FEE) + BOND, 0), "{name}");
    }
}

#[test]
fn the_claim_window_forfeits_an_uncommitted_claim() {
    let mut w = World::new();
    let req = w.create_request(60, &price_query(), true);
    let sats = [0x60; 32];
    let s = canned::session(&w.context(req), sats, [60; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats));
    assert!(w.settle(req).is_err(), "inside the window, before the deadline");
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.commit(req, &s).is_err(), "commit after the window");
    let before = w.balance(&w.requester_token);
    w.settle(req).unwrap();
    assert_eq!(w.state(&req), rq::EXPIRED);
    // Claimed, never committed: the bond is forfeit to the requester with the fee.
    assert_eq!(w.balance(&w.requester_token) - before, FEE + BOND);
}

/// The config is initialised by the program's upgrade authority only: not by the first caller,
/// not under a forged ProgramData account, not for a program made immutable.
#[test]
fn only_the_upgrade_authority_initialises_the_config() {
    let mut w = World::unconfigured();
    let p = w.payer.pubkey();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("init_config", &[w.ix.init_config(p, &CONFIG)], &[]).is_err(), "an immutable program: nobody");
    w.set_upgrade_authority(Some(p));
    assert!(w.send("init_config", &[w.ix.init_config(stranger.pubkey(), &CONFIG)], &[&stranger]).is_err(), "first caller, not the authority");
    // A ProgramData look-alike at another address naming the stranger.
    let mut fake = w.svm.get_account(&program_data(&w.program)).unwrap();
    fake.data[13..45].copy_from_slice(&stranger.pubkey().to_bytes());
    let fake_at = Address::new_unique();
    w.svm.set_account(fake_at, fake).unwrap();
    let mut ix = w.ix.init_config(stranger.pubkey(), &CONFIG);
    ix.accounts.last_mut().unwrap().pubkey = fake_at;
    assert!(w.send("init_config", &[ix], &[&stranger]).is_err(), "a forged ProgramData account");
    // sol-review F5: lamports sent to the config's address beforehand do not block it.
    w.svm.airdrop(&w.ix.pdas.config(), 1_000_000).unwrap();
    w.send("init_config", &[w.ix.init_config(p, &CONFIG)], &[]).unwrap();
}

/// sol-review F6: the fee split and the finisher's reward are fixed when the request is created;
/// a configuration changed afterwards does not reach it, and the reward is capped.
#[test]
fn a_funded_request_keeps_the_terms_it_was_created_with() {
    let mut w = World::new();
    let p = w.payer.pubkey();
    let req = w.create_request(15, &price_query(), true);
    let greedy = ConfigParams { seats_bps: 8_000, opener_reward: FEE, ..CONFIG };
    w.send("set_config", &[w.ix.set_config(p, &greedy)], &[]).unwrap();
    let sats = [0x15; 32];
    let s = canned::session(&w.context(req), sats, [15; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":3}}")), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 80).unwrap();
    w.release(req, &s, 1, 80).unwrap();
    w.stream(req, &s.records).unwrap();
    let bp = w.balance(&w.prover_token);
    w.settle(req).unwrap();
    assert_eq!(w.balance(&w.prover_token) - bp, prover_share(FEE) + BOND, "the split as at creation");
    // Created under the greedy configuration: the reward is capped at a tenth of the fee.
    let req = w.create_request(16, &price_query(), true);
    let d = w.data(&req);
    assert_eq!(u64::from_le_bytes(d[rq::OPENER_REWARD..rq::OPENER_REWARD + 8].try_into().unwrap()), FEE / 10);
}

#[test]
fn a_burn_over_the_cap_is_refused() {
    let mut w = World::new();
    let p = w.payer.pubkey();
    let over = ConfigParams { burn_bps: 2_001, ..CONFIG };
    assert!(w.send("set_config", &[w.ix.set_config(p, &over)], &[]).is_err());
    let at = ConfigParams { burn_bps: 2_000, ..CONFIG };
    w.send("set_config", &[w.ix.set_config(p, &at)], &[]).unwrap();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("set_config", &[w.ix.set_config(stranger.pubkey(), &at)], &[&stranger]).is_err(), "not the admin");
}

#[test]
fn commit_refusals() {
    let mut w = World::new();
    // Slots before the claim, so `SlotHashes` holds one to date a session wrongly with.
    w.svm.warp_to_slot(w.now().0 + 3);
    let req = w.create_request(6, &price_query(), true);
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
    assert!(try_with(&mut w, &|s| s.engine = ENGINE_ASYMMETRIC_SHARED).is_err(), "asymmetric where authenticated is required");
    assert!(try_with(&mut w, &|s| s.engine = 5).is_err(), "resumption");
    assert!(try_with(&mut w, &|s| s.engine = 3).is_err(), "split hybrid");
    assert!(try_with(&mut w, &|s| s.binding = 1).is_err(), "seat-bound request");
    assert!(try_with(&mut w, &|s| s.split = 1).is_err(), "key-update split");
    assert!(try_with(&mut w, &|s| s.release = pqtlsn_sol_wire::statement::Release::Relayed).is_err(), "relayed release");
    assert!(try_with(&mut w, &|s| s.suite = 0x1301).is_err(), "AES suite");
    assert!(try_with(&mut w, &|s| s.time_unix -= 1_000).is_err(), "stale statement");
    // The slot that dates the session: the chain's hash for it, at or after the claim.
    let (slot, _) = (good.statement.slot, good.statement.slot_hash);
    assert!(try_with(&mut w, &|s| s.slot_hash = [9; 32]).is_err(), "a slot hash that is not the chain's");
    assert!(try_with(&mut w, &|s| s.slot = slot + 1).is_err(), "a slot the chain has not hashed");
    let sh = w.data(&Address::new_from_array(pqtlsn_sol_wire::slots::ID));
    let (before, before_hash) = pqtlsn_sol_wire::slots::entries(&sh).unwrap().find(|(s, _)| *s < slot).expect("an earlier slot in SlotHashes");
    assert!(
        try_with(&mut w, &|s| {
            s.slot = before;
            s.slot_hash = before_hash;
        })
        .is_err(),
        "a real slot from before the claim (a session run earlier)"
    );
    // Junk commitment from a key other than the submitter.
    let other = Keypair::new();
    w.svm.airdrop(&other.pubkey(), 1_000_000_000).unwrap();
    let ix = w.ix.commit(other.pubkey(), req, w.set, &good.statement.to_bytes(), &good.resp_commit, 1, &good.pad, &good.salt);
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
    w.stream(req, &good.records).unwrap();
    w.settle(req).unwrap();
    let set = w.data(&w.set);
    let earned = |k: usize| {
        let at = pqtlsn_sol_wire::account::seats::seat(k) + pqtlsn_sol_wire::account::seats::EARNED;
        u64::from_le_bytes(set[at..at + 8].try_into().unwrap())
    };
    let seats = (FEE - CONFIG.opener_reward) / 10;
    assert_eq!((earned(0), earned(1), earned(2)), (0, seats / 2, seats / 2), "the wrong share is not paid");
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
    w.send("create_seat_set", &[w.ix.create_seat_set(p, 3, &GENESIS, 1, &one)], &[]).unwrap();
    w.set = w.ix.pdas.seat_set(&p, 3);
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
    let req = w.create_request(80, &price_query(), false);
    // What the seat holds: its share, SATS_0 xor pad.
    let held = session(&w, req, honest.clone()).shares(1, 1)[0];
    assert_ne!(held, sats);
    let injected = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &held);
    let s = session(&w, req, injected);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 800).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED, "the program recovers SATS_0 from the share and the posted pad");
    assert!(w.stream(req, &s.records).is_err() || w.state(&req) != rq::FULFILLED, "injected records do not fulfil");
    assert_ne!(w.state(&req), rq::FULFILLED);
    // The control: the server's records, sealed under SATS_0.
    let req = w.create_request(81, &price_query(), false);
    let s = session(&w, req, honest);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 801).unwrap();
    w.stream(req, &s.records).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// sol-review-3 H3: once the secret is out every seat's share follows from the posted ones, so a
/// release then is refused (it would be a claim on the seats' fee for no work), and only the seats
/// that released before it are paid.
#[test]
fn a_release_after_the_secret_is_out_is_refused_and_unpaid() {
    let mut w = World::new();
    let (req, s) = up_to_release(&mut w, 31, &canned::Spec::new(&http("{\"data\":{\"price\":3}}")));
    // Seat 2 never ran the session; it interpolates its share from seats 0 and 1 and signs it.
    let posted = w.data(&req);
    let at = |k: usize| pqtlsn_sol_program::tail::SHARES + k * 32;
    let pts = [(0u8, posted[at(0)..at(0) + 32].try_into().unwrap()), (1u8, posted[at(1)..at(1) + 32].try_into().unwrap())];
    let interpolated = pqtlsn_sol_wire::release::interpolate_at(&pts, 3).unwrap();
    assert_eq!(interpolated, s.shares(3, 2)[2], "the polynomial is public once released");
    let e = w.release(req, &s, 2, 131).unwrap_err();
    assert!(e.contains("Custom(1)"), "a release after the secret is out: {e}");
    w.stream(req, &s.records).unwrap();
    w.settle(req).unwrap();
    let set = w.data(&w.set);
    let earned = |k: usize| {
        let at = pqtlsn_sol_wire::account::seats::seat(k) + pqtlsn_sol_wire::account::seats::EARNED;
        u64::from_le_bytes(set[at..at + 8].try_into().unwrap())
    };
    let seats = (FEE - CONFIG.opener_reward) / 10;
    assert_eq!((earned(0), earned(1), earned(2)), (seats / 2, seats / 2, 0));
}

/// sol-review-3 M1: a commitment just before the deadline leaves the seats the release window
/// after it (a seat releases only on the finalized commitment); the seats are silent only after it.
#[test]
fn a_commitment_at_the_deadline_leaves_the_seats_their_release_window() {
    let mut w = World::new();
    let req = w.create_request_with(32, &price_query(), true, 400, 400);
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
    // sol-review-3 L6: the grace period runs from the release, here after the deadline.
    w.svm.warp_to_slot(deadline + rq::OPEN_GRACE_SLOTS + 100);
    w.stream(req, &s.records).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    // The control: past the window a release is refused and the silent seats are the seats'.
    let req2 = w.create_request_with(33, &price_query(), true, 400, 400);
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
    let req = w.create_request(12, &price_query(), true);
    let sats = [0x12; 32];
    let s = canned::session(&w.context(req), sats, [12; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats));
    w.commit(req, &s).unwrap();
    let good = w.seat_release(req, &s, 0);
    let forged_records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &sats);
    let r2 = commitment(&Keccak256, RESPONSE_DOMAIN, &s.statement.sid, forged_records.iter().map(Vec::as_slice)).unwrap();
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

#[test]
fn asymmetric_engine_accepted_when_the_request_allows_it() {
    let mut w = World::new();
    // The asymmetric engine is a prover and one notary: a one-seat set, threshold 1.
    let p = w.payer.pubkey();
    let one = [(w.seat_owners[0].pubkey(), seat_keys()[0].public_key(), SEAT_EXPIRY)];
    w.send("create_seat_set", &[w.ix.create_seat_set(p, 2, &GENESIS, 1, &one)], &[]).unwrap();
    w.set = w.ix.pdas.seat_set(&p, 2);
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
    // Refused where the request demands the authenticated engine...
    let strict = w.create_request(70, &price_query(), true);
    assert!(w.commit(strict, &session(&w, strict)).is_err());
    // ...accepted, attested by the one notary, opened and fulfilled where it allows it.
    let req = w.create_request(7, &price_query(), false);
    let s = session(&w, req);
    w.commit(req, &s).unwrap();
    // sol-review F1: once the notary has signed and released, the prover holds the keys and could
    // encrypt records of its own; a second commitment of them under the same statement (which the
    // signature covers, and which names no response) is refused, as is the same one again.
    let forged = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &sats);
    let mut s2 = s.clone();
    s2.resp_commit = commitment(&Keccak256, RESPONSE_DOMAIN, &s.statement.sid, forged.iter().map(Vec::as_slice)).unwrap();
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
    // The forged records do not stream; the committed ones fulfil.
    assert!(w.stream(req, &s2.records).is_err());
    w.stream(req, &s.records).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

#[test]
fn a_reused_leaf_is_refused_and_double_signing_is_slashed() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":3}}"));
    let (_, s1) = up_to_release(&mut w, 8, &spec);
    // Seat 0 used leaf 108 for request 8; using it again for request 9 is refused on-chain.
    let req2 = w.create_request(9, &price_query(), true);
    let sats = [0x50; 32];
    let s2 = canned::session(&w.context(req2), sats, [9; 32], canned::records(&spec, &sats));
    w.commit(req2, &s2).unwrap();
    assert!(w.release(req2, &s2, 0, 108).is_err(), "leaf reuse");
    // Anyone holding both signatures slashes the seat's stake.
    let req1 = w.ix.pdas.request(&w.requester.pubkey(), 8);
    let d1 = w.seat_release(req1, &s1, 0).digest(&Keccak256);
    let d2 = w.seat_release(req2, &s2, 0).digest(&Keccak256);
    let sig1 = seat_keys()[0].sign(108, &d1, &[108; 20]).unwrap();
    let sig2 = seat_keys()[0].sign(108, &d2, &[9; 20]).unwrap();
    // The challenger pays its own transactions (one signature each).
    let ch = w.payer.pubkey();
    let ch_token = token_acct(&mut w.svm, &ch, 0);
    w.send("slash_stage", &[w.ix.slash_stage(ch, w.set, 0, None, &d1, &sig1)], &[]).unwrap();
    // Seven accounts and an 868-byte signature need the lookup table to fit.
    assert!(w.send_v0("slash_finish", &[w.ix.slash_finish(ch, w.set, ch_token, &d1, &sig1)]).is_err(), "same digest");
    w.send_v0("slash_finish", &[w.ix.slash_finish(ch, w.set, ch_token, &d2, &sig2)]).unwrap();
    assert_eq!(w.balance(&ch_token), 1_000_000);
    // sol-review F8b: the slashed seat attests no more.
    assert!(w.release(req2, &s2, 0, 109).is_err(), "a slashed seat's release");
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
    let req = w.create_request(79, &price_query(), true);
    let sats = [0x79; 32];
    let s = canned::session(&w.context(req), sats, [79; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 1, 4).unwrap();
    let reused = seat_keys()[1].sign(4, &d, &[1; 20]).unwrap();
    assert!(
        w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.set, 1, 0, &new_pk, exp, &reused)], &[]).is_err(),
        "a leaf spent on a release"
    );
    let bad = seat_keys()[0].sign(5, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.set, 1, 0, &new_pk, exp, &bad)], &[]).is_err(), "signed by another seat");
    let sig = seat_keys()[1].sign(5, &d, &[1; 20]).unwrap();
    assert!(
        w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.set, 1, 0, &new_pk, exp + 1, &sig)], &[]).is_err(),
        "expiry not the signed one"
    );
    w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.set, 1, 0, &new_pk, exp, &sig)], &[]).unwrap();
    assert!(w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "rotation event logged: {:?}", w.last_logs);
    // The replayed rotation is refused (the epoch moved).
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.set, 1, 0, &new_pk, exp, &sig)], &[]).is_err());
    // The rotated-out key no longer counts; the new one does.
    let req = w.create_request(80, &price_query(), true);
    let sats = [0x80; 32];
    let s = canned::session(&w.context(req), sats, [80; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    w.commit(req, &s).unwrap();
    assert!(w.release(req, &s, 1, 30).is_err(), "rotated-out root");
    let rel = w.seat_release(req, &s, 1);
    w.release_signed(req, &new, &rel, 30).unwrap();
    // sol-review F8b: a double signature by the rotated-out key (epoch 0) is still slashable,
    // through the key the rotation kept.
    let (d1, d2) = ([0xd1; 32], [0xd2; 32]);
    let (sig1, sig2) = (seat_keys()[1].sign(9, &d1, &[1; 20]).unwrap(), seat_keys()[1].sign(9, &d2, &[2; 20]).unwrap());
    let ch = w.payer.pubkey();
    let ch_token = token_acct(&mut w.svm, &ch, 0);
    assert!(w.send("slash_stage", &[w.ix.slash_stage(ch, w.set, 1, None, &d1, &sig1)], &[]).is_err(), "not the current key");
    // Five accounts and an 868-byte signature need the lookup table to fit.
    w.send_v0("slash_stage", &[w.ix.slash_stage(ch, w.set, 1, Some(0), &d1, &sig1)]).unwrap();
    w.send_v0("slash_finish", &[w.ix.slash_finish(ch, w.set, ch_token, &d2, &sig2)]).unwrap();
    assert_eq!(w.balance(&ch_token), 1_000_000, "the stake, slashed after the rotation");
}

/// sol-review F8a: a seat's owner takes its stake back once its key has expired and the challenge
/// period after it has passed, not before.
#[test]
fn a_seats_stake_is_withdrawn_after_expiry_and_the_challenge_period() {
    let mut w = World::new();
    let owner = w.seat_owners[2].insecure_clone();
    let t = token_acct(&mut w.svm, &owner.pubkey(), 0);
    let withdraw = |w: &mut World| w.send("withdraw_stake", &[w.ix.withdraw_stake(owner.pubkey(), w.set, t, 2)], &[&owner]);
    assert!(withdraw(&mut w).is_err(), "a live seat");
    w.send("expire_seat", &[w.ix.expire_seat(owner.pubkey(), w.set, 2)], &[&owner]).unwrap();
    let (slot, _) = w.now();
    assert!(withdraw(&mut w).is_err(), "inside the challenge period");
    w.svm.warp_to_slot(slot + pqtlsn_sol_wire::account::seats::STAKE_CHALLENGE_SLOTS);
    assert!(withdraw(&mut w).is_err(), "at its last slot");
    w.svm.warp_to_slot(slot + pqtlsn_sol_wire::account::seats::STAKE_CHALLENGE_SLOTS + 1);
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let st = token_acct(&mut w.svm, &stranger.pubkey(), 0);
    assert!(w.send("withdraw_stake", &[w.ix.withdraw_stake(stranger.pubkey(), w.set, st, 2)], &[&stranger]).is_err(), "not the owner");
    withdraw(&mut w).unwrap();
    assert_eq!(w.balance(&t), 1_000_000);
    let set = w.data(&w.set);
    let at = pqtlsn_sol_wire::account::seats::seat(2) + pqtlsn_sol_wire::account::seats::STAKE;
    assert_eq!(u64::from_le_bytes(set[at..at + 8].try_into().unwrap()), 0);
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
    let req = w.create_request(81, &price_query(), true);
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
    let req = w.create_request(10, &price_query(), true);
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
    // Committed in time, not released: the requester gets the fee, the prover its bond.
    assert_eq!((w.balance(&w.requester_token) - br, w.balance(&w.prover_token) - bp), (FEE, BOND));
}

/// sol-review F2: a prover that has read the released answer and dislikes it cannot withhold it
/// for free. The seats posted their releases themselves, so the request is released whether or not
/// the prover wants it; not streaming to the end by the deadline plus the grace period forfeits the
/// bond (the prover alone holds the committed ciphertext, and nothing else can stop a stream).
#[test]
fn a_released_answer_withheld_by_the_prover_forfeits_its_bond() {
    let mut w = World::new();
    let req = w.create_request(13, &price_query(), true);
    let sats = [0x13; 32];
    let s = canned::session(&w.context(req), sats, [13; 32], canned::records(&canned::Spec::new(&http(&body_of(1_500))), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 0, 60).unwrap();
    w.release(req, &s, 2, 60).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // The prover streams a little, then stops.
    let txs = stream_txs(&s.records, STREAM_DATA);
    w.stream_tx(req, &txs[0]).unwrap();
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline + 1);
    assert!(w.settle(req).is_err(), "inside the grace period");
    let release_slot = u64::from_le_bytes(w.data(&req)[rq::RELEASE_SLOT..rq::RELEASE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(rq::open_end(deadline, release_slot, s.records.len() as u32) + 1);
    assert!(w.stream_tx(req, &txs[1]).is_err(), "past the grace period");
    let (br, bp) = (w.balance(&w.requester_token), w.balance(&w.prover_token));
    w.settle(req).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_UNOPENED.to_le_bytes());
    assert_eq!((w.balance(&w.requester_token) - br, w.balance(&w.prover_token) - bp), (FEE + BOND, 0));
}

/// A release that lands at the deadline leaves the grace period to stream in, and the prover is
/// paid as usual.
#[test]
fn a_late_release_streams_in_the_grace_period_and_pays() {
    let mut w = World::new();
    let req = w.create_request(14, &price_query(), true);
    let sats = [0x14; 32];
    let s = canned::session(&w.context(req), sats, [14; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":7}}")), &sats));
    w.commit(req, &s).unwrap();
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline);
    w.release(req, &s, 0, 70).unwrap();
    w.release(req, &s, 1, 70).unwrap();
    w.svm.warp_to_slot(deadline + 10);
    w.stream(req, &s.records).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let bp = w.balance(&w.prover_token);
    w.settle(req).unwrap();
    assert_eq!(w.balance(&w.prover_token) - bp, prover_share(FEE) + BOND);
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
    let (sol_program, server_id, pdas, set) = (w.program, w.server_id, w.ix.pdas, w.set);
    let init_data = |q: &Query| {
        let mut d = vec![0u8];
        d.extend(sol_program.as_ref());
        d.extend(server_id);
        d.extend(TEMPLATE);
        d.extend(600u32.to_le_bytes());
        d.push(1);
        d.extend(FEE.to_le_bytes());
        d.extend(BOND.to_le_bytes());
        d.extend(2_000u64.to_le_bytes());
        d.extend(CLAIM_WINDOW.to_le_bytes());
        d.extend(p.to_bytes());
        d.extend(set.to_bytes());
        d.push(2);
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
    let consumer_token = token_acct(&mut w.svm, &consumer, 10 * FEE);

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
                m(w.server, false),
                m(w.set, true),
                m(consumer_token, true),
                m(dregg_mint(), false),
                m(token_2022(), false),
                m(pqtlsn_sol_client::SYSTEM, false),
                m(w.program, false),
                m(w.ix.pdas.config(), false),
            ],
            data: [vec![1u8], nonce.to_le_bytes().to_vec()].concat(),
        }
    };
    assert!(w.send_signed_v0("consumer_ask", &[ask(&w, stranger.pubkey(), 76)], &stranger).is_err(), "only the admin asks");
    assert_eq!(w.balance(&consumer_token), 10 * FEE);
    let nonce = 77u64;
    let req = w.ix.pdas.request(&consumer, nonce);
    w.send_v0("consumer_ask", &[ask(&w, p, nonce)]).unwrap();
    assert_eq!(w.balance(&consumer_token), 9 * FEE);
    let d = w.data(&req);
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
    w.stream(req, &s.records).unwrap();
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
    // Coordinator Q11: another seat set, a lower threshold, the other engine, another requester.
    let refused_with = |w: &mut World, f: &dyn Fn(&mut Vec<u8>)| {
        let mut a = forged.clone();
        f(&mut a.data);
        w.svm.set_account(w.ix.pdas.request(&consumer, 78), a).unwrap();
        w.send("consumer_use", &[use_ix(78)], &[]).is_err()
    };
    assert!(refused_with(&mut w, &|d| d[rq::SEAT_SET..rq::SEAT_SET + 32].copy_from_slice(&[9; 32])), "another seat set");
    assert!(refused_with(&mut w, &|d| d[rq::THRESHOLD] = 1), "a threshold below the consumer's");
    assert!(refused_with(&mut w, &|d| d[rq::ENGINE] = ENGINE_ASYMMETRIC_SHARED), "the two-party engine where authenticated is required");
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
    w.send("settle", &[w.ix.settle(req, set, w.prover_token, consumer_token)], &[]).unwrap();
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
    let req = w.create_request(90, &price_query(), true);
    let r = w.requester.insecure_clone();
    let (payer, rt) = (w.payer.pubkey(), w.requester_token);
    let close = |w: &mut World, to: Address| w.send("close", &[w.ix.close_request(r.pubkey(), req, rt, to)], &[&r]);
    assert!(close(&mut w, payer).is_err(), "not settled");
    // Expire it uncommitted (the claim window) and settle.
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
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

/// A seat set is closed by its creator once nothing refers to it: no unsettled request, no open
/// key log, no staged challenge, no stake or fees in its vault. Key logs close by the seat's
/// owner after the challenge period (rent to whoever posted the rotation); a staged challenge is
/// withdrawn by its challenger; a server pin by whoever registered it. Every rent goes back.
#[test]
fn seat_sets_key_logs_challenges_and_pins_close_when_unused_and_return_their_rent() {
    use pqtlsn_sol_wire::account::seats as st;
    let mut w = World::new();
    let creator = w.payer.pubkey();
    let creator_token = token_acct(&mut w.svm, &creator, 0);
    let close_set = |w: &mut World| w.send("close_seat_set", &[w.ix.close_seat_set(creator, w.set, creator_token)], &[]);
    // A request names the set until it settles.
    let req = w.create_request(91, &price_query(), true);
    assert_eq!(w.u32_at(&w.set, st::OPEN_REQUESTS), 1);
    assert!(close_set(&mut w).is_err(), "an unsettled request");
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    w.settle(req).unwrap();
    assert_eq!(w.u32_at(&w.set, st::OPEN_REQUESTS), 0);
    assert!(close_set(&mut w).is_err(), "stake in the vault");

    // Seat 1 rotates (a key log, paid by a third party) and a challenge is staged and withdrawn.
    let rotator = Keypair::new();
    w.svm.airdrop(&rotator.pubkey(), 1_000_000_000).unwrap();
    let new = JortsKey::generate([0x91; 32], [0x92; 20]);
    let new_pk = new.public_key();
    let exp = w.now().0 + 10;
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
    let sig = seat_keys()[1].sign(40, &d, &[1; 20]).unwrap();
    let rot = w.ix.rotate_seat_root(rotator.pubkey(), w.set, 1, 0, &new_pk, exp, &sig);
    w.send_signed_v0("rotate", &[rot], &rotator).unwrap();
    assert_eq!(w.u32_at(&w.set, st::KEY_LOGS), 1);
    let ch = Keypair::new();
    w.svm.airdrop(&ch.pubkey(), 1_000_000_000).unwrap();
    let dg = [0xd9; 32];
    let sig0 = seat_keys()[0].sign(41, &dg, &[0; 20]).unwrap();
    let ch_before = w.lamports(&ch.pubkey());
    w.send_signed_v0("slash_stage", &[w.ix.slash_stage(ch.pubkey(), w.set, 0, None, &dg, &sig0)], &ch).unwrap();
    assert_eq!(w.u32_at(&w.set, st::SLASHES), 1);
    assert!(w.send("cancel_slash", &[w.ix.cancel_slash(creator, w.set)], &[]).is_err(), "not this challenger's");
    w.send_signed_v0("cancel_slash", &[w.ix.cancel_slash(ch.pubkey(), w.set)], &ch).unwrap();
    assert_eq!(w.u32_at(&w.set, st::SLASHES), 0);
    assert_eq!(w.lamports(&ch.pubkey()) + 2 * tx_fee(1), ch_before, "the challenge's rent back");

    // Every seat ends and its stake is withdrawn after the challenge period.
    let mut owner_tokens = Vec::new();
    for k in 0..3 {
        let o = w.seat_owners[k].insecure_clone();
        owner_tokens.push(token_acct(&mut w.svm, &o.pubkey(), 0));
        w.send("expire_seat", &[w.ix.expire_seat(o.pubkey(), w.set, k as u8)], &[&o]).unwrap();
    }
    let owner1 = w.seat_owners[1].insecure_clone();
    let close_log = |w: &mut World, payer: Address| w.send("close_key_log", &[w.ix.close_key_log(owner1.pubkey(), w.set, 1, 0, payer)], &[&owner1]);
    assert!(close_log(&mut w, rotator.pubkey()).is_err(), "inside the challenge period");
    w.svm.warp_to_slot(w.now().0 + st::STAKE_CHALLENGE_SLOTS + 1);
    for (k, t) in owner_tokens.iter().enumerate() {
        let o = w.seat_owners[k].insecure_clone();
        w.send("withdraw_stake", &[w.ix.withdraw_stake(o.pubkey(), w.set, *t, k as u8)], &[&o]).unwrap();
    }
    assert!(close_set(&mut w).is_err(), "a key log is open");
    assert!(close_log(&mut w, creator).is_err(), "the rent goes to whoever posted the rotation");
    let log = w.ix.pdas.seat_key(&w.set, 1, 0);
    let (log_rent, rot_before) = (w.lamports(&log), w.lamports(&rotator.pubkey()));
    close_log(&mut w, rotator.pubkey()).unwrap();
    assert_eq!(w.lamports(&rotator.pubkey()), rot_before + log_rent);
    assert_eq!(w.u32_at(&w.set, st::KEY_LOGS), 0);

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
    assert_eq!(w.lamports(&w.set), 0);
    assert_eq!(w.lamports(&creator) + tx_fee(1), before + rent);

    // The server pin: only its registrant closes it, and anyone may register it again.
    let sid = w.server_id;
    assert!(w.send("close_server", &[w.ix.close_server(stranger.pubkey(), &sid)], &[&stranger]).is_err(), "not the registrant");
    let rent = w.lamports(&w.server);
    let before = w.lamports(&creator);
    w.send("close_server", &[w.ix.close_server(creator, &sid)], &[]).unwrap();
    assert_eq!(w.lamports(&creator) + tx_fee(1), before + rent);
    w.send("register_server", &[w.ix.register_server(stranger.pubkey(), SERVER_NAME, &SPKI, &sid)], &[&stranger]).unwrap();
}
