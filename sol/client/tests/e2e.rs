//! sol-pqtlsn end to end in LiteSVM: the program built for SBF v3 (`cargo-build-sbf --arch v3` in
//! `sol/program`, or `SOL_PQTLSN_SO`), a DREGG-shaped Token-2022 mint, three seats with real Jorts
//! Everyday80 keys (threshold 2), and canned sessions sealed with real ChaCha20-Poly1305.
//! Measures compute units and transaction bytes per instruction and per response size, and
//! refutes the program on the plan's attacks.

use litesvm::LiteSVM;
use pqtlsn_crypto::{jorts::JortsKey, keccak::Keccak256};
use pqtlsn_sol_client::{canned, dregg_mint, program_data, stream_pieces, token, token_2022, ConfigParams, Ix};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::digest;
use pqtlsn_sol_wire::records::{commitment, RESPONSE_DOMAIN};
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
const CONFIG: ConfigParams = ConfigParams { seats_bps: 1_000, burn_bps: 500, treasury_bps: 500, opener_reward: 10_000, server_fee: 50_000 };
const CLAIM_WINDOW: u64 = 300;
const SEAT_EXPIRY: u64 = 1_000_000;

/// What the prover receives from a fee for an outcome that pays it (bond excluded).
fn prover_share(fee: u64) -> u64 {
    let rest = fee - CONFIG.opener_reward;
    rest - rest / 10 - rest / 20 - rest / 20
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
    treasury: Address,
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
        let treasury = token_acct(&mut svm, &Address::new_unique(), 0);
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
            treasury,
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
        let (p, treasury, opener_token, server_id) = (w.payer.pubkey(), w.treasury, w.opener_token, w.server_id);
        w.set_upgrade_authority(Some(p));
        w.send("init_config", &[w.ix.init_config(p, treasury, &CONFIG)], &[]).unwrap();
        w.send("register_server", &[w.ix.register_server(p, opener_token, treasury, SERVER_NAME, &SPKI, &server_id)], &[]).unwrap();
        assert_eq!(w.balance(&treasury), CONFIG.server_fee);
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

    fn now(&self) -> (u64, i64) {
        let c: solana_clock::Clock = self.svm.get_sysvar();
        (c.slot, c.unix_timestamp)
    }

    fn create_request(&mut self, nonce: u64, query: &Query, require_auth: bool) -> Address {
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
            slot + 2_000,
            require_auth,
            &TEMPLATE,
            b"https://api.example.com/v1/price?symbol=DREGG",
            CLAIM_WINDOW,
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
        let ix = self.ix.commit(p.pubkey(), req, self.set, &s.statement.to_bytes(), &s.resp_commit, s.records.len() as u32);
        self.send("commit", &[ix], &[&p])
    }

    fn attest(&mut self, req: Address, statement: &Statement, seat: usize, leaf: u32) -> Result<u64, String> {
        let d = statement.digest(&Keccak256);
        let sig = seat_keys()[seat].sign(leaf, &d, &[leaf as u8 ^ seat as u8; 20]).unwrap();
        let ix = self.ix.attest(self.payer.pubkey(), req, self.set, seat as u8, &sig);
        self.send("attest", &[ix], &[])
    }

    fn reveal(&mut self, req: Address, sats: &[u8; 32]) -> Result<u64, String> {
        let ix = self.ix.reveal(self.payer.pubkey(), req, sats);
        self.send("reveal", &[ix], &[])
    }

    fn stream(&mut self, req: Address, records: &[Vec<u8>], max_ct: usize) -> Result<(), String> {
        for rec in records {
            for (begin, ct) in stream_pieces(rec, max_ct) {
                let b = begin.as_ref().map(|(h, t)| (h, t));
                let ix = self.ix.stream(self.payer.pubkey(), req, b, &ct);
                self.send("stream", &[ix], &[])?;
            }
        }
        Ok(())
    }

    fn settle(&mut self, req: Address) -> Result<u64, String> {
        let ix = self.ix.settle(req, self.set, self.prover_token, self.requester_token, self.opener_token, self.treasury);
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

/// Largest ciphertext per stream transaction that fits 1,232 bytes with the compute-budget
/// instruction (whole 64-byte chunks).
const MAX_CT: usize = 960;

fn happy(w: &mut World, nonce: u64, spec: &canned::Spec) -> Address {
    let q = price_query();
    let req = w.create_request(nonce, &q, true);
    let sats = [nonce as u8 ^ 0x5c; 32];
    let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(spec, &sats));
    w.commit(req, &s).unwrap();
    w.attest(req, &s.statement, 0, nonce as u32 * 2).unwrap();
    w.attest(req, &s.statement, 2, nonce as u32 * 2).unwrap();
    w.reveal(req, &sats).unwrap();
    w.stream(req, &s.records, MAX_CT).unwrap();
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
        let (_, cu_att, b_att) = w.meter.total("attest");
        let (_, cu_c, b_c) = w.meter.total("commit");
        let (_, cu_r, _) = w.meter.total("reveal");
        report.push(format!(
            "response {:>6} B (body {:>5}, {} records): commit {} CU {} B | attest x2 {} CU {} B | reveal {} CU | stream {} tx {} CU (max {} B/tx), {:.1} CU/B",
            resp.len(), body.len(), spec_records(&spec), cu_c, b_c, cu_att, b_att, cu_r, n, cu, max_b, cu as f64 / resp.len() as f64
        ));
        // Settlement: prover gets fee less seats and burn shares plus its bond back.
        let before_p = w.balance(&w.prover_token);
        w.settle(req).unwrap();
        assert_eq!(w.balance(&w.prover_token) - before_p, prover_share(FEE) + BOND);
        let r = w.requester.insecure_clone();
        w.send("close", &[w.ix.close_request(r.pubkey(), req)], &[&r]).unwrap();
        assert!(w.svm.get_account(&req).is_none_or(|a| a.lamports == 0));
    }
    // Seats 0 and 2 attested each of the three requests; each is owed half the seats' share.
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

/// A full session up to (and including) reveal; returns the request and the session.
fn up_to_reveal(w: &mut World, nonce: u64, spec: &canned::Spec) -> (Address, canned::Session) {
    let req = w.create_request(nonce, &price_query(), true);
    let sats = [0x33 ^ nonce as u8; 32];
    let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(spec, &sats));
    w.commit(req, &s).unwrap();
    w.attest(req, &s.statement, 0, 100 + nonce as u32).unwrap();
    w.attest(req, &s.statement, 1, 100 + nonce as u32).unwrap();
    w.reveal(req, &sats).unwrap();
    (req, s)
}

#[test]
fn forged_chunk_or_reordered_records_never_conclude() {
    let mut w = World::new();
    let mut spec = canned::Spec::new(&http(&body_of(400)));
    spec.record_size = 200;
    let (req, s) = up_to_reveal(&mut w, 2, &spec);
    // A flipped ciphertext byte: the stream ends, does not match R, and is reset to record 0.
    let mut forged = s.records.clone();
    forged[1][40] ^= 1;
    w.stream(req, &forged, MAX_CT).unwrap();
    assert_eq!(w.state(&req), rq::OPENING);
    // Records swapped: likewise.
    let mut swapped = s.records.clone();
    swapped.swap(0, 1);
    w.stream(req, &swapped, MAX_CT).unwrap();
    assert_eq!(w.state(&req), rq::OPENING);
    // A record re-encrypted under the now public key with different content passes its tag but not R.
    let mut reforged = s.records.clone();
    reforged[0] = canned::seal(&s.sats, 0, &http("{\"data\":{\"price\":9}}")[..200.min(http("{\"data\":{\"price\":9}}").len())], 23, 0);
    let _ = w.stream(req, &reforged, MAX_CT);
    assert_eq!(w.state(&req), rq::OPENING);
    // The genuine stream after the resets still fulfils.
    w.stream(req, &s.records, MAX_CT).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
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
    w.attest(req, &s.statement, 0, 7).unwrap();
    w.attest(req, &s.statement, 1, 7).unwrap();
    w.reveal(req, &sats).unwrap();
    w.stream(req, &s.records, MAX_CT).unwrap();
    assert_eq!(w.state(&req), rq::FAULTED);
    let before = w.balance(&w.requester_token);
    w.settle(req).unwrap();
    assert_eq!(w.balance(&w.requester_token) - before, FEE - CONFIG.opener_reward + BOND);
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
    w.attest(req, &s.statement, 0, 8).unwrap();
    w.attest(req, &s.statement, 1, 8).unwrap();
    w.reveal(req, &sats).unwrap();
    w.stream(req, &s.records, MAX_CT).unwrap();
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
        w.attest(req, &s.statement, 0, 9 + i as u32).unwrap();
        w.attest(req, &s.statement, 1, 9 + i as u32).unwrap();
        w.reveal(req, &sats).unwrap();
        w.stream(req, &s.records, MAX_CT).unwrap();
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
    let (p, treasury) = (w.payer.pubkey(), w.treasury);
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("init_config", &[w.ix.init_config(p, treasury, &CONFIG)], &[]).is_err(), "an immutable program: nobody");
    w.set_upgrade_authority(Some(p));
    assert!(
        w.send("init_config", &[w.ix.init_config(stranger.pubkey(), treasury, &CONFIG)], &[&stranger]).is_err(),
        "first caller, not the authority"
    );
    // A ProgramData look-alike at another address naming the stranger.
    let mut fake = w.svm.get_account(&program_data(&w.program)).unwrap();
    fake.data[13..45].copy_from_slice(&stranger.pubkey().to_bytes());
    let fake_at = Address::new_unique();
    w.svm.set_account(fake_at, fake).unwrap();
    let mut ix = w.ix.init_config(stranger.pubkey(), treasury, &CONFIG);
    ix.accounts.last_mut().unwrap().pubkey = fake_at;
    assert!(w.send("init_config", &[ix], &[&stranger]).is_err(), "a forged ProgramData account");
    w.send("init_config", &[w.ix.init_config(p, treasury, &CONFIG)], &[]).unwrap();
}

#[test]
fn burn_plus_treasury_over_the_cap_is_refused() {
    let mut w = World::new();
    let p = w.payer.pubkey();
    let over = ConfigParams { burn_bps: 1_500, treasury_bps: 501, ..CONFIG };
    assert!(w.send("set_config", &[w.ix.set_config(p, w.treasury, &over)], &[]).is_err());
    let at = ConfigParams { burn_bps: 1_500, treasury_bps: 500, ..CONFIG };
    w.send("set_config", &[w.ix.set_config(p, w.treasury, &at)], &[]).unwrap();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("set_config", &[w.ix.set_config(stranger.pubkey(), w.treasury, &at)], &[&stranger]).is_err(), "not the admin");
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
    let ix = w.ix.commit(other.pubkey(), req, w.set, &good.statement.to_bytes(), &good.resp_commit, 1);
    assert!(w.send("commit", &[ix], &[&other]).is_err(), "non-submitter");
    // Reveal before a quorum, then with a wrong secret.
    w.commit(req, &good).unwrap();
    assert!(w.commit(req, &good).is_err(), "a second commitment under the authenticated engine is a reroll");
    assert!(w.reveal(req, &sats).is_err(), "no quorum yet");
    w.attest(req, &good.statement, 1, 11).unwrap();
    assert!(w.attest(req, &good.statement, 1, 12).is_err(), "one seat counts once");
    w.attest(req, &good.statement, 2, 11).unwrap();
    assert!(w.reveal(req, &[0x48; 32]).is_err(), "wrong secret");
    w.reveal(req, &sats).unwrap();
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
    w.attest(req, &s.statement, 0, 700).unwrap();
    w.reveal(req, &sats).unwrap();
    w.stream(req, &s.records, MAX_CT).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

#[test]
fn a_reused_leaf_is_refused_and_double_signing_is_slashed() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":3}}"));
    let (_, s1) = up_to_reveal(&mut w, 8, &spec);
    // Seat 0 used leaf 108 for request 8; using it again for request 9 is refused on-chain.
    let req2 = w.create_request(9, &price_query(), true);
    let sats = [0x50; 32];
    let s2 = canned::session(&w.context(req2), sats, [9; 32], canned::records(&spec, &sats));
    w.commit(req2, &s2).unwrap();
    assert!(w.attest(req2, &s2.statement, 0, 108).is_err(), "leaf reuse");
    // Anyone holding both signatures slashes the seat's stake.
    let d1 = s1.statement.digest(&Keccak256);
    let d2 = s2.statement.digest(&Keccak256);
    let sig1 = seat_keys()[0].sign(108, &d1, &[108; 20]).unwrap();
    let sig2 = seat_keys()[0].sign(108, &d2, &[9; 20]).unwrap();
    // The challenger pays its own transactions (one signature each).
    let ch = w.payer.pubkey();
    let ch_token = token_acct(&mut w.svm, &ch, 0);
    w.send("slash_stage", &[w.ix.slash_stage(ch, w.set, 0, &d1, &sig1)], &[]).unwrap();
    // Seven accounts and an 868-byte signature need the lookup table to fit.
    assert!(w.send_v0("slash_finish", &[w.ix.slash_finish(ch, w.set, ch_token, &d1, &sig1)]).is_err(), "same digest");
    w.send_v0("slash_finish", &[w.ix.slash_finish(ch, w.set, ch_token, &d2, &sig2)]).unwrap();
    assert_eq!(w.balance(&ch_token), 1_000_000);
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
    let bad = seat_keys()[0].sign(5, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.set, 1, &new_pk, exp, &bad)], &[]).is_err(), "signed by another seat");
    let sig = seat_keys()[1].sign(5, &d, &[1; 20]).unwrap();
    assert!(
        w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.set, 1, &new_pk, exp + 1, &sig)], &[]).is_err(),
        "expiry not the signed one"
    );
    w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.set, 1, &new_pk, exp, &sig)], &[]).unwrap();
    assert!(w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "rotation event logged: {:?}", w.last_logs);
    // The replayed rotation is refused (the epoch moved).
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.set, 1, &new_pk, exp, &sig)], &[]).is_err());
    // The rotated-out key no longer counts; the new one does.
    let req = w.create_request(80, &price_query(), true);
    let sats = [0x80; 32];
    let s = canned::session(&w.context(req), sats, [80; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    w.commit(req, &s).unwrap();
    assert!(w.attest(req, &s.statement, 1, 30).is_err(), "rotated-out root");
    let sig = new.sign(30, &s.statement.digest(&Keccak256), &[3; 20]).unwrap();
    w.send("attest", &[w.ix.attest(w.payer.pubkey(), req, w.set, 1, &sig)], &[]).unwrap();
}

#[test]
fn an_expired_seat_cannot_attest_and_the_count_is_exact() {
    let mut w = World::new();
    let owner = w.seat_owners[2].insecure_clone();
    w.send("expire_seat", &[w.ix.expire_seat(owner.pubkey(), w.set, 2)], &[&owner]).unwrap();
    assert!(w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "expiry event logged");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("expire_seat", &[w.ix.expire_seat(stranger.pubkey(), w.set, 1)], &[&stranger]).is_err(), "neither owner nor creator");
    let (slot, _) = w.now();
    w.svm.warp_to_slot(slot + 1);
    let req = w.create_request(81, &price_query(), true);
    let sats = [0x81; 32];
    let s = canned::session(&w.context(req), sats, [81; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats));
    w.commit(req, &s).unwrap();
    assert!(w.reveal(req, &sats).is_err(), "no signature at all");
    assert!(w.attest(req, &s.statement, 2, 31).is_err(), "expired seat");
    w.attest(req, &s.statement, 0, 31).unwrap();
    assert!(w.attest(req, &s.statement, 0, 32).is_err(), "the same seat twice");
    assert!(w.reveal(req, &sats).is_err(), "one of two");
    w.attest(req, &s.statement, 1, 31).unwrap();
    w.reveal(req, &sats).unwrap();
}

#[test]
fn committed_but_never_released_refunds_both_at_the_deadline() {
    let mut w = World::new();
    let req = w.create_request(10, &price_query(), true);
    // Committed but never opened: expires only at the deadline.
    let sats = [0x10; 32];
    let s = canned::session(&w.context(req), sats, [10; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats));
    w.commit(req, &s).unwrap();
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.settle(req).is_err(), "before the deadline");
    w.svm.warp_to_slot(w.now().0 + 3_000);
    let (br, bp) = (w.balance(&w.requester_token), w.balance(&w.prover_token));
    w.settle(req).unwrap();
    assert_eq!(w.state(&req), rq::EXPIRED);
    // Committed in time, never released: the requester gets the fee, the prover its bond.
    assert_eq!((w.balance(&w.requester_token) - br, w.balance(&w.prover_token) - bp), (FEE, BOND));
}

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
    let mut init = vec![0u8];
    init.extend(w.program.as_ref());
    init.extend(w.server_id);
    init.extend(TEMPLATE);
    init.extend(600u32.to_le_bytes());
    let ix = Instruction {
        program_id: consumer_prog,
        accounts: vec![AccountMeta::new(p, true), AccountMeta::new(consumer, false), AccountMeta::new_readonly(pqtlsn_sol_client::SYSTEM, false)],
        data: init,
    };
    w.send("consumer_init", &[ix], &[]).unwrap();
    let consumer_token = token_acct(&mut w.svm, &consumer, 10 * FEE);

    let nonce = 77u64;
    let req = w.ix.pdas.request(&consumer, nonce);
    let (slot, _) = w.now();
    let q = price_query();
    let mut ask = vec![1u8];
    ask.extend(nonce.to_le_bytes());
    ask.extend(FEE.to_le_bytes());
    ask.extend(BOND.to_le_bytes());
    ask.extend((slot + 2_000).to_le_bytes());
    ask.push(1);
    let url = b"https://api.example.com/v1/price?symbol=DREGG";
    ask.extend((url.len() as u16).to_le_bytes());
    ask.extend(url);
    ask.extend(CLAIM_WINDOW.to_le_bytes());
    ask.extend(q.encode());
    let m = |a: Address, wr: bool| if wr { AccountMeta::new(a, false) } else { AccountMeta::new_readonly(a, false) };
    let ix = Instruction {
        program_id: consumer_prog,
        accounts: vec![
            AccountMeta::new(p, true),
            m(consumer, false),
            m(req, true),
            m(w.ix.pdas.escrow(&req), true),
            m(w.server, false),
            m(w.set, false),
            m(consumer_token, true),
            m(dregg_mint(), false),
            m(token_2022(), false),
            m(pqtlsn_sol_client::SYSTEM, false),
            m(w.program, false),
        ],
        data: ask,
    };
    w.send_v0("consumer_ask", &[ix]).unwrap();
    assert_eq!(w.balance(&consumer_token), 9 * FEE);

    let use_ix = Instruction {
        program_id: consumer_prog,
        accounts: vec![m(consumer, true), m(req, false)],
        data: [vec![2u8], nonce.to_le_bytes().to_vec()].concat(),
    };
    assert!(w.send("consumer_use", &[use_ix.clone()], &[]).is_err(), "not fulfilled yet");

    let pr = w.prover.insecure_clone();
    w.send("claim", &[w.ix.claim(pr.pubkey(), req, w.prover_token)], &[&pr]).unwrap();
    w.svm.warp_to_slot(w.now().0 + 1);
    let sats = [0x61; 32];
    let mut spec = canned::Spec::new(&http(&body_of(500)));
    spec.tickets = 1;
    let s = canned::session(&w.context(req), sats, [0x77; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    w.attest(req, &s.statement, 0, 900).unwrap();
    w.attest(req, &s.statement, 1, 900).unwrap();
    w.reveal(req, &sats).unwrap();
    w.stream(req, &s.records, MAX_CT).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let cu = w.send("consumer_use", &[use_ix], &[]).unwrap();
    let c = w.data(&consumer);
    assert_eq!(u64::from_le_bytes(c[L::PRICE_MICRO..L::PRICE_MICRO + 8].try_into().unwrap()), 42_100);
    println!("consumer Use (read path, no CPI): {cu} CU");
}
