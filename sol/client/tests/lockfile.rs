//! The lockfile attestation (`sol/lockfile`) with the registry sentry (`sol/sentry`) in LiteSVM:
//! both programs built for SBF v3 (`cargo-build-sbf --arch v3` in each), a DREGG-shaped mint, and
//! FULFILLED sol-pqtlsn request accounts placed at their addresses (the sentry's reading checks
//! are its own tests'; what is tested here is what the readings do to an attestation and who is
//! paid). The subject is this repository's example consumer, loaded as an upgradeable program.

use litesvm::LiteSVM;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_lockfile_attestation::{self as la, layout as L, View};
use pqtlsn_registry_sentry as rs;
use pqtlsn_sol_client::lockfile::{self as lf, AttIx, Entry, Lock};
use pqtlsn_sol_client::{dregg_mint, program_data, token, token_2022, SYSTEM};
use pqtlsn_sol_extract::{TYPE_BOOL, TYPE_STRING};
use pqtlsn_sol_wire::account::request as rq;
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::path::PathBuf;

const HOST: &[u8] = b"crates.io";
const SPKI: [u8; 32] = [0x3a; 32];
const NOW: i64 = 1_796_930_728;
const BOUNTY: u64 = 2_000_000;
const DEADLINE: u64 = 5_000;
const CREATED: &[u8] = b"2024-11-11T21:04:04.377510Z";
const OSV_HOST: &[u8] = b"api.osv.dev";
const OSV_SPKI: [u8; 32] = [0x05; 32];

fn so(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../target/deploy/{name}.so"))
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn token_acct(svm: &mut LiteSVM, owner: &Address, amount: u64) -> Address {
    let a = Address::new_unique();
    let acct =
        Account { lamports: 10_000_000, data: token::account(&dregg_mint(), owner, amount), owner: token_2022(), executable: false, rent_epoch: 0 };
    svm.set_account(a, acct).unwrap();
    a
}

fn balance(svm: &LiteSVM, a: &Address) -> u64 {
    svm.get_account(a).map_or(0, |x| token::amount(&x.data))
}

struct World {
    svm: LiteSVM,
    /// Stands in for sol-pqtlsn: the owner of the request accounts the sentry reads.
    sol: Address,
    sentry_program: Address,
    sentry: Address,
    att_ix: AttIx,
    admin: Keypair,
    payer: Keypair,
    payer_token: Address,
    /// The subject: the example consumer, upgradeable, the payer its upgrade authority.
    subject: Address,
    seats: Vec<Address>,
    nonce: u64,
    /// A sentry of source OSV (another admin's), with the same seats.
    osv_sentry: Address,
    /// The watch terms `attest` uses.
    watch: lf::Watch,
}

fn entry(krate: &str, version: &str, sum: u8) -> Entry {
    Entry { krate: krate.into(), version: version.into(), checksum: [sum; 32] }
}

fn lock3() -> Lock {
    Lock {
        entries: vec![entry("anyhow", "1.0.93", 0xa1), entry("log", "0.4.10", 0xb2), entry("serde", "1.0.215", 0xc3)],
        sha256: [0x55; 32],
        ..Lock::default()
    }
}

impl World {
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        let sentry_program = Address::new_from_array([0x5e; 32]);
        let lockfile_program = Address::new_from_array([0x1f; 32]);
        svm.add_program_from_file(sentry_program, so("pqtlsn_registry_sentry")).expect("sentry .so");
        svm.add_program_from_file(lockfile_program, so("pqtlsn_lockfile_attestation")).expect("lockfile .so");
        let subject = Address::new_from_array([0xc0; 32]);
        svm.add_program_from_file(subject, so("pqtlsn_sol_consumer")).expect("consumer .so");
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = NOW;
        svm.set_sysvar(&clock);
        let mint = dregg_mint();
        let m = Account { lamports: 10_000_000, data: token::mint(&mint, 10_000_000_000_000), owner: token_2022(), executable: false, rent_epoch: 0 };
        svm.set_account(mint, m).unwrap();
        let (admin, payer) = (Keypair::new(), Keypair::new());
        for k in [&admin, &payer] {
            svm.airdrop(&k.pubkey(), 100_000_000_000).unwrap();
        }
        let payer_token = token_acct(&mut svm, &payer.pubkey(), 1_000_000_000);
        // The payer is the subject's upgrade authority.
        let pd = program_data(&subject);
        let mut a = svm.get_account(&pd).unwrap();
        a.data[12] = 1;
        a.data[13..45].copy_from_slice(payer.pubkey().as_ref());
        svm.set_account(pd, a).unwrap();
        let sentry = Address::find_program_address(&[rs::layout::sentry::SEED, admin.pubkey().as_ref()], &sentry_program).0;
        let seats = (0..3).map(|_| Address::new_unique()).collect();
        let mut w = World {
            svm,
            sol: Address::new_from_array([0x9d; 32]),
            sentry_program,
            sentry,
            att_ix: AttIx { program: lockfile_program },
            admin,
            payer,
            payer_token,
            subject,
            seats,
            nonce: 1,
            osv_sentry: Address::default(),
            watch: lf::Watch::default(),
        };
        let mut d = vec![0u8];
        d.extend(w.sol.as_ref());
        d.push(rs::SOURCE_CRATES_IO);
        d.push(HOST.len() as u8);
        d.extend(HOST);
        d.extend(3600u32.to_le_bytes());
        d.push(1);
        d.extend(SPKI);
        d.push(w.seats.len() as u8);
        w.seats.clone().iter().for_each(|s| d.extend(s.as_ref()));
        let accounts = vec![AccountMeta::new(w.admin.pubkey(), true), AccountMeta::new(sentry, false), AccountMeta::new_readonly(SYSTEM, false)];
        let admin = w.admin.insecure_clone();
        w.send(&[Instruction { program_id: sentry_program, accounts, data: d.clone() }], &admin, &[]).unwrap();
        // The OSV sentry: another creator, source OSV, OSV's name and key.
        let osv_admin = Keypair::new();
        w.svm.airdrop(&osv_admin.pubkey(), 1_000_000_000).unwrap();
        w.osv_sentry = Address::find_program_address(&[rs::layout::sentry::SEED, osv_admin.pubkey().as_ref()], &sentry_program).0;
        let mut d = vec![0u8];
        d.extend(w.sol.as_ref());
        d.push(rs::SOURCE_OSV);
        d.push(OSV_HOST.len() as u8);
        d.extend(OSV_HOST);
        d.extend(3600u32.to_le_bytes());
        d.push(1);
        d.extend(OSV_SPKI);
        d.push(w.seats.len() as u8);
        w.seats.clone().iter().for_each(|s| d.extend(s.as_ref()));
        let accounts =
            vec![AccountMeta::new(osv_admin.pubkey(), true), AccountMeta::new(w.osv_sentry, false), AccountMeta::new_readonly(SYSTEM, false)];
        w.send(&[Instruction { program_id: sentry_program, accounts, data: d }], &osv_admin, &[]).unwrap();
        w
    }

    fn send(&mut self, ixs: &[Instruction], fee_payer: &Keypair, extra: &[&Keypair]) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000)];
        all.extend_from_slice(ixs);
        let mut signers = vec![fee_payer];
        signers.extend_from_slice(extra);
        let tx = Transaction::new_signed_with_payer(&all, Some(&fee_payer.pubkey()), &signers, self.svm.latest_blockhash());
        let bytes = wincode::serialize(&tx).unwrap().len();
        assert!(bytes <= 1232, "{bytes} B");
        self.svm.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|e| format!("{:?} {}", e.err, e.meta.logs.join("\n")))
    }

    fn warp(&mut self, slots: u64) {
        let mut clock: solana_clock::Clock = self.svm.get_sysvar();
        clock.slot += slots;
        self.svm.set_sysvar(&clock);
    }

    fn artifact(&self, krate: &str, version: &str) -> Address {
        lf::artifact(&self.sentry_program, &self.sentry, krate, version)
    }

    fn track(&mut self, krate: &str, version: &str) {
        let art = self.artifact(krate, version);
        if self.svm.get_account(&art).is_some_and(|a| a.owner == self.sentry_program) {
            return;
        }
        let mut d = vec![2u8, krate.len() as u8];
        d.extend(krate.as_bytes());
        d.push(version.len() as u8);
        d.extend(version.as_bytes());
        let accounts = vec![
            AccountMeta::new(self.payer.pubkey(), true),
            AccountMeta::new_readonly(self.sentry, false),
            AccountMeta::new(art, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ];
        let p = self.payer.insecure_clone();
        self.send(&[Instruction { program_id: self.sentry_program, accounts, data: d }], &p, &[]).unwrap();
    }

    /// A FULFILLED reading of (crate, version) by seat `seat` naming `checksum`, asked for by
    /// `requester`, at its request address; the address.
    fn fulfilled(&mut self, krate: &str, version: &str, seat: usize, checksum: &[u8; 32], requester: &Address) -> Address {
        self.fulfilled_y(krate, version, seat, checksum, requester, b"false", NOW as u64 - 5)
    }

    /// [`Self::fulfilled`] with its `yanked` value and server date.
    #[allow(clippy::too_many_arguments)]
    fn fulfilled_y(
        &mut self,
        krate: &str,
        version: &str,
        seat: usize,
        checksum: &[u8; 32],
        requester: &Address,
        yanked: &[u8],
        date: u64,
    ) -> Address {
        self.nonce += 1;
        let nonce = self.nonce;
        let (addr, bump) =
            Address::find_program_address(&[pqtlsn_sol_wire::account::REQUEST_SEED, requester.as_ref(), &nonce.to_le_bytes()], &self.sol);
        let q = rs::queries(rs::SOURCE_CRATES_IO).unwrap();
        let n = rs::N_QUERIES;
        let results = rq::HEAD_LEN + n * rq::QUERY_STRIDE;
        let mut d = vec![0u8; results + (n - 1) * rq::RESULT_ROW_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::FULFILLED;
        d[rq::BUMP] = bump;
        d[rq::N_QUERIES] = n as u8;
        d[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(requester.as_ref());
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(self.seats[seat].as_ref());
        let sid = pqtlsn_sol_wire::digest::server_id(&Keccak256, HOST, &SPKI).unwrap();
        d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&sid);
        let t = rs::template_digest(&Keccak256, rs::SOURCE_CRATES_IO, HOST, krate.as_bytes(), version.as_bytes()).unwrap();
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&t);
        d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
        d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].copy_from_slice(&999u64.to_le_bytes());
        for (k, qk) in q.iter().enumerate() {
            d[rq::QUERY + k * rq::QUERY_STRIDE..rq::QUERY + k * rq::QUERY_STRIDE + rq::QUERY_SIZE].copy_from_slice(qk);
        }
        d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(results as u32).to_le_bytes());
        let sum = hex(checksum);
        let vals: [(&[u8], u8); 5] = [
            (krate.as_bytes(), TYPE_STRING),
            (version.as_bytes(), TYPE_STRING),
            (sum.as_bytes(), TYPE_STRING),
            (CREATED, TYPE_STRING),
            (yanked, TYPE_BOOL),
        ];
        d[rq::RESULT_KIND] = vals[0].1;
        d[rq::RESULT_LEN] = vals[0].0.len() as u8;
        d[rq::RESULT_VALUE..rq::RESULT_VALUE + vals[0].0.len()].copy_from_slice(vals[0].0);
        for (k, (v, kind)) in vals.iter().enumerate().skip(1) {
            let at = results + (k - 1) * rq::RESULT_ROW_LEN;
            d[at + 4] = *kind;
            d[at + 5] = v.len() as u8;
            d[at + 8..at + 8 + v.len()].copy_from_slice(v);
        }
        self.svm.set_account(addr, Account { lamports: 10_000_000, data: d, owner: self.sol, executable: false, rent_epoch: 0 }).unwrap();
        addr
    }

    /// An OSV reading of (crate, version) by seat `seat`, asked for by `requester`, at `date`:
    /// FULFILLED naming advisory `id`, or (None) UNANSWERED with `/vulns/0/id` absent; the address.
    fn osv(&mut self, krate: &str, version: &str, seat: usize, requester: &Address, id: Option<&[u8]>, date: u64) -> Address {
        self.nonce += 1;
        let nonce = self.nonce;
        let (addr, bump) =
            Address::find_program_address(&[pqtlsn_sol_wire::account::REQUEST_SEED, requester.as_ref(), &nonce.to_le_bytes()], &self.sol);
        let results = rq::HEAD_LEN + rq::QUERY_STRIDE;
        let mut d = vec![0u8; results];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::BUMP] = bump;
        d[rq::N_QUERIES] = 1;
        d[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(requester.as_ref());
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(self.seats[seat].as_ref());
        let sid = pqtlsn_sol_wire::digest::server_id(&Keccak256, OSV_HOST, &OSV_SPKI).unwrap();
        d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&sid);
        let t = rs::template_digest(&Keccak256, rs::SOURCE_OSV, OSV_HOST, krate.as_bytes(), version.as_bytes()).unwrap();
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&t);
        d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
        d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].copy_from_slice(&999u64.to_le_bytes());
        d[rq::QUERY..rq::QUERY + rq::QUERY_SIZE].copy_from_slice(&rs::query(rs::SOURCE_OSV, 0).unwrap());
        d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(results as u32).to_le_bytes());
        if let Some(v) = id {
            d[rq::STATE] = rq::FULFILLED;
            d[rq::RESULT_KIND] = TYPE_STRING;
            d[rq::RESULT_LEN] = v.len() as u8;
            d[rq::RESULT_VALUE..rq::RESULT_VALUE + v.len()].copy_from_slice(v);
        } else {
            d[rq::STATE] = rq::UNANSWERED;
            d[rq::RESULT_CODE..rq::RESULT_CODE + 4].copy_from_slice(&48u32.to_le_bytes());
        }
        self.svm.set_account(addr, Account { lamports: 10_000_000, data: d, owner: self.sol, executable: false, rent_epoch: 0 }).unwrap();
        addr
    }

    /// `Flag` sent by a stranger, paying `tokens` if it confirms.
    fn flag(&mut self, att: Address, index: u16, kind: u8, request: Address, tokens: &[Address]) -> Result<u64, String> {
        let stranger = Keypair::new();
        self.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
        let source = if kind == la::ADVISORY { self.osv_sentry } else { self.sentry };
        self.send(&[self.att_ix.flag(stranger.pubkey(), att, index, kind, source, request, tokens)], &stranger, &[])
    }

    /// `Record` with the seat's reading kept, `keeper` sending and paying; the seat reading's address.
    fn record(
        &mut self,
        keeper: &Keypair,
        krate: &str,
        version: &str,
        seat: usize,
        checksum: &[u8; 32],
        requester: &Address,
    ) -> Result<Address, String> {
        self.track(krate, version);
        let req = self.fulfilled(krate, version, seat, checksum, requester);
        let art = self.artifact(krate, version);
        let sr = lf::seat_reading(&self.sentry_program, &art, &self.seats[seat]);
        let accounts = vec![
            AccountMeta::new_readonly(keeper.pubkey(), true),
            AccountMeta::new_readonly(self.sentry, false),
            AccountMeta::new(art, false),
            AccountMeta::new_readonly(req, false),
            AccountMeta::new(keeper.pubkey(), true),
            AccountMeta::new(sr, false),
            AccountMeta::new_readonly(SYSTEM, false),
        ];
        let cu = self.send(&[Instruction { program_id: self.sentry_program, accounts, data: vec![3] }], keeper, &[])?;
        println!("record with the seat's reading {cu} CU");
        Ok(sr)
    }

    /// Create and post `lock`, the payer signing as the subject's upgrade authority when `signed`.
    fn attest(&mut self, lock: &Lock, quorum: u8, signed: bool) -> Result<Address, String> {
        let att = Keypair::new();
        let len = AttIx::account_len(lock);
        let lamports = self.svm.minimum_balance_for_rent_exemption(len);
        let p = self.payer.pubkey();
        let mut alloc = vec![0u8; 4];
        alloc.extend(lamports.to_le_bytes());
        alloc.extend((len as u64).to_le_bytes());
        alloc.extend(self.att_ix.program.as_ref());
        let create_account =
            Instruction { program_id: SYSTEM, accounts: vec![AccountMeta::new(p, true), AccountMeta::new(att.pubkey(), true)], data: alloc };
        let seats = self.seats.clone();
        let terms = lf::Terms { subject: self.subject, quorum, seats: &seats, bounty: BOUNTY, deadline_slots: DEADLINE, watch: self.watch };
        let create = self.att_ix.create(p, att.pubkey(), self.sentry, program_data(&self.subject), signed.then_some(p), &terms, lock);
        let payer = self.payer.insecure_clone();
        let create_cu = self.send(&[create_account, create], &payer, &[&att])?;
        let mut post_cu = 0;
        for b in lock.post_batches(900) {
            post_cu = post_cu.max(self.send(&[self.att_ix.post(p, att.pubkey(), &b)], &payer, &[])?);
        }
        println!("create {create_cu} CU, post at most {post_cu} CU");
        Ok(att.pubkey())
    }

    fn fill(&mut self, att: Address, sr: Address, requester_token: Address, index: u16) -> Result<u64, String> {
        let stranger = Keypair::new();
        self.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
        self.send(&[self.att_ix.fill(att, sr, requester_token, index)], &stranger, &[])
    }

    fn seal(&mut self, att: Address) -> Result<u64, String> {
        let payer = self.payer.insecure_clone();
        self.send(&[self.att_ix.seal(payer.pubkey(), att, self.payer_token)], &payer, &[])
    }

    fn view(&self, att: &Address) -> Vec<u8> {
        self.svm.get_account(att).unwrap().data
    }
}

fn code(e: &str) -> u32 {
    let at = e.find("Custom(").unwrap_or_else(|| panic!("no custom error: {e}")) + 7;
    e[at..].split(')').next().unwrap().parse().unwrap()
}

#[test]
fn the_sentry_keeps_each_seats_first_reading_and_its_requester() {
    let mut w = World::new();
    let keeper = Keypair::new();
    w.svm.airdrop(&keeper.pubkey(), 1_000_000_000).unwrap();
    let requester = Address::new_unique();
    let sr = w.record(&keeper, "serde", "1.0.215", 1, &[0xc3; 32], &requester).unwrap();
    let a = w.svm.get_account(&sr).unwrap();
    assert_eq!(a.owner, w.sentry_program);
    let got = rs::SeatReading::from_bytes(&a.data).unwrap();
    assert_eq!((got.requester, got.reading.seat, got.reading.checksum), (requester.to_bytes(), w.seats[1].to_bytes(), [0xc3; 32]));
    assert_eq!(got.key, rs::artifact_key(&Keccak256, b"serde", b"1.0.215"));
    assert_eq!((got.sentry, got.artifact), (w.sentry.to_bytes(), w.artifact("serde", "1.0.215").to_bytes()));
    // A second reading from the same seat leaves the first; the artifact compares it as before.
    let other = Address::new_unique();
    w.record(&keeper, "serde", "1.0.215", 1, &[0xc3; 32], &other).unwrap();
    assert_eq!(rs::SeatReading::from_bytes(&w.svm.get_account(&sr).unwrap().data).unwrap().requester, requester.to_bytes());
    let art = w.svm.get_account(&w.artifact("serde", "1.0.215")).unwrap().data;
    assert_eq!(rs::History::read(&art).unwrap().count, 2);
    // A seat reading at another seat's address is refused.
    w.track("log", "0.4.10");
    let req = w.fulfilled("log", "0.4.10", 0, &[0xb2; 32], &requester);
    let art = w.artifact("log", "0.4.10");
    let wrong = lf::seat_reading(&w.sentry_program, &art, &w.seats[2]);
    let accounts = vec![
        AccountMeta::new_readonly(keeper.pubkey(), true),
        AccountMeta::new_readonly(w.sentry, false),
        AccountMeta::new(art, false),
        AccountMeta::new_readonly(req, false),
        AccountMeta::new(keeper.pubkey(), true),
        AccountMeta::new(wrong, false),
        AccountMeta::new_readonly(SYSTEM, false),
    ];
    let e = w.send(&[Instruction { program_id: w.sentry_program, accounts, data: vec![3] }], &keeper, &[]).unwrap_err();
    assert!(e.contains("InvalidSeeds"), "{e}");
}

#[test]
fn readings_already_recorded_complete_it_at_seal_for_nothing() {
    let mut w = World::new();
    let keeper = Keypair::new();
    w.svm.airdrop(&keeper.pubkey(), 1_000_000_000).unwrap();
    let rt = token_acct(&mut w.svm, &keeper.pubkey(), 0);
    let lock = lock3();
    let srs: Vec<Address> =
        lock.entries.clone().iter().map(|e| w.record(&keeper, &e.krate, &e.version, 0, &e.checksum, &keeper.pubkey()).unwrap()).collect();
    let att = w.attest(&lock, 1, true).unwrap();
    for (i, sr) in srs.iter().enumerate() {
        w.fill(att, *sr, rt, i as u16).unwrap();
    }
    let before = balance(&w.svm, &w.payer_token);
    w.seal(att).unwrap();
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!((v.state(), v.present(), v.u64(L::PAID)), (la::COMPLETE, 3, 0));
    assert_eq!(v.a32(L::DIGEST), lock.digest(), "the digest a reader computes from the lockfile");
    assert_eq!((v.a32(L::SUBJECT), v.a32(L::PAYER)), (w.subject.to_bytes(), w.payer.pubkey().to_bytes()));
    assert_eq!((d[L::AUTHORITY_SIGNED], v.a32(L::AUTHORITY)), (1, w.payer.pubkey().to_bytes()));
    assert_eq!((balance(&w.svm, &w.payer_token), balance(&w.svm, &rt)), (before, 0), "nothing deposited, nothing paid");
}

#[test]
fn an_open_attestation_pays_each_reading_to_its_requester_whoever_fills_it() {
    let mut w = World::new();
    let lock = lock3();
    let att = w.attest(&lock, 2, false).unwrap();
    let before = balance(&w.svm, &w.payer_token);
    w.seal(att).unwrap();
    assert_eq!(before - balance(&w.svm, &w.payer_token), 6 * BOUNTY, "bounty x quorum x entries, exactly");
    let escrow = w.att_ix.escrow(&att);
    assert_eq!(balance(&w.svm, &escrow), 6 * BOUNTY);
    // Two keepers, each asking one seat; strangers send the Fills.
    let (k1, k2) = (Keypair::new(), Keypair::new());
    for k in [&k1, &k2] {
        w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    }
    let (t1, t2) = (token_acct(&mut w.svm, &k1.pubkey(), 0), token_acct(&mut w.svm, &k2.pubkey(), 0));
    let mut cu = 0;
    for (i, e) in lock.entries.clone().iter().enumerate() {
        for (k, t, seat) in [(&k1, t1, 0), (&k2, t2, 2)] {
            let sr = w.record(k, &e.krate, &e.version, seat, &e.checksum, &k.pubkey()).unwrap();
            // Anyone's token account of another owner is refused.
            let wrong = if t == t1 { t2 } else { t1 };
            assert_eq!(code(&w.fill(att, sr, wrong, i as u16).unwrap_err()), la::refuse::TOKEN);
            cu = cu.max(w.fill(att, sr, t, i as u16).unwrap());
        }
    }
    println!("fill: {cu} CU at most");
    assert_eq!((balance(&w.svm, &t1), balance(&w.svm, &t2)), (3 * BOUNTY, 3 * BOUNTY));
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!((v.state(), v.u64(L::OWED), v.u64(L::PAID), balance(&w.svm, &escrow)), (la::COMPLETE, 0, 6 * BOUNTY, 0));
    assert_eq!(d[L::AUTHORITY_SIGNED], 0, "the authority did not sign");
    // Closing returns both accounts' rent to the payer.
    let lamports = w.svm.get_balance(&w.payer.pubkey()).unwrap();
    let rent = w.svm.get_balance(&att).unwrap() + w.svm.get_balance(&escrow).unwrap();
    let payer = w.payer.insecure_clone();
    w.send(&[w.att_ix.close(payer.pubkey(), att, w.payer_token)], &payer, &[]).unwrap();
    assert_eq!(w.svm.get_balance(&w.payer.pubkey()).unwrap(), lamports + rent - 5_000);
    assert!(w.svm.get_account(&att).is_none_or(|a| a.data.is_empty()));
}

#[test]
fn a_seat_naming_another_checksum_fails_it_with_both_sides_and_the_rest_returns() {
    let mut w = World::new();
    let lock = lock3();
    let att = w.attest(&lock, 1, false).unwrap();
    w.seal(att).unwrap();
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    let good = w.record(&k, "anyhow", "1.0.93", 0, &[0xa1; 32], &k.pubkey()).unwrap();
    w.fill(att, good, t, 0).unwrap();
    let bad = w.record(&k, "serde", "1.0.215", 1, &[0xee; 32], &k.pubkey()).unwrap();
    w.fill(att, bad, t, 2).unwrap();
    assert_eq!(balance(&w.svm, &t), 2 * BOUNTY, "a reading the payer's terms asked for is paid whatever it says");
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!(v.state(), la::FAILED);
    assert_eq!(v.entry(2).unwrap().checksum, [0xc3; 32]);
    assert_eq!(v.a32(L::FAIL_ADDRESS), bad.to_bytes());
    assert_eq!(rs::SeatReading::from_bytes(&d[L::FAIL_READING..L::OSV_SENTRY]).unwrap().reading.checksum, [0xee; 32]);
    // A seat that agrees cannot clear it.
    let agree = w.record(&k, "serde", "1.0.215", 2, &[0xc3; 32], &k.pubkey()).unwrap();
    assert_eq!(code(&w.fill(att, agree, t, 2).unwrap_err()), la::refuse::STATE);
    let before = balance(&w.svm, &w.payer_token);
    let s = Keypair::new();
    w.svm.airdrop(&s.pubkey(), 1_000_000_000).unwrap();
    w.send(&[w.att_ix.reclaim(att, w.payer_token)], &s, &[]).unwrap();
    assert_eq!(balance(&w.svm, &w.payer_token) - before, BOUNTY, "the reading never brought returns");
}

#[test]
fn an_open_attestation_lapses_at_its_deadline_and_returns_the_rest() {
    let mut w = World::new();
    let att = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att).unwrap();
    let s = Keypair::new();
    w.svm.airdrop(&s.pubkey(), 1_000_000_000).unwrap();
    assert_eq!(code(&w.send(&[w.att_ix.reclaim(att, w.payer_token)], &s, &[]).unwrap_err()), la::refuse::NOT_YET);
    let payer = w.payer.insecure_clone();
    assert_eq!(code(&w.send(&[w.att_ix.close(payer.pubkey(), att, w.payer_token)], &payer, &[]).unwrap_err()), la::refuse::STATE);
    w.warp(DEADLINE + 1);
    // Past the deadline a reading recorded in time is no longer paid, Reclaim or not (kimi F4).
    let k0 = Keypair::new();
    w.svm.airdrop(&k0.pubkey(), 1_000_000_000).unwrap();
    let t0 = token_acct(&mut w.svm, &k0.pubkey(), 0);
    let overdue = w.record(&k0, "anyhow", "1.0.93", 0, &[0xa1; 32], &k0.pubkey()).unwrap();
    assert_eq!(code(&w.fill(att, overdue, t0, 0).unwrap_err()), la::refuse::LATE);
    assert_eq!(balance(&w.svm, &t0), 0);
    let before = balance(&w.svm, &w.payer_token);
    w.send(&[w.att_ix.reclaim(att, w.payer_token)], &s, &[]).unwrap();
    assert_eq!(balance(&w.svm, &w.payer_token) - before, 3 * BOUNTY);
    assert_eq!(View::new(&w.view(&att)).unwrap().state(), la::LAPSED);
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    let late = w.record(&k, "log", "0.4.10", 0, &[0xb2; 32], &k.pubkey()).unwrap();
    assert_eq!(code(&w.fill(att, late, t, 1).unwrap_err()), la::refuse::STATE);
}

#[test]
fn fill_takes_only_the_sentrys_reading_of_that_entry_from_an_accepted_seat_once() {
    let mut w = World::new();
    let lock = lock3();
    let att = w.attest(&lock, 2, false).unwrap();
    w.seal(att).unwrap();
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    let sr = w.record(&k, "log", "0.4.10", 1, &[0xb2; 32], &k.pubkey()).unwrap();
    assert_eq!(code(&w.fill(att, sr, t, 0).unwrap_err()), la::refuse::SUBJECT, "log's reading for anyhow");
    assert_eq!(code(&w.fill(att, sr, t, 3).unwrap_err()), la::refuse::INDEX);
    // The same bytes in an account the sentry program does not own.
    let mut forged = w.svm.get_account(&sr).unwrap();
    forged.owner = Address::new_unique();
    let f = Address::new_unique();
    w.svm.set_account(f, forged).unwrap();
    assert_eq!(code(&w.fill(att, f, t, 1).unwrap_err()), la::refuse::SENTRY);
    w.fill(att, sr, t, 1).unwrap();
    assert_eq!(code(&w.fill(att, sr, t, 1).unwrap_err()), la::refuse::COUNTED);
    // A seat this attestation does not accept, though the sentry lists it.
    let lock1 = Lock { entries: vec![entry("log", "0.4.10", 0xb2)], ..Lock::default() };
    let all = w.seats.clone();
    w.seats.truncate(2);
    let narrow = w.attest(&lock1, 1, false).unwrap();
    w.seats = all;
    let sr3 = w.record(&k, "log", "0.4.10", 2, &[0xb2; 32], &k.pubkey()).unwrap();
    assert_eq!(code(&w.fill(narrow, sr3, t, 0).unwrap_err()), la::refuse::SEAT);
    // Posting after the seal, and a seal by another than the payer.
    let payer = w.payer.insecure_clone();
    assert_eq!(code(&w.send(&[w.att_ix.post(payer.pubkey(), att, &lock.post_batches(900)[0])], &payer, &[]).unwrap_err()), la::refuse::STATE);
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let st = token_acct(&mut w.svm, &stranger.pubkey(), 1_000_000);
    let narrow2 = w.attest(&lock1, 1, false).unwrap();
    let e = w.send(&[w.att_ix.seal(stranger.pubkey(), narrow2, st)], &stranger, &[]).unwrap_err();
    assert_eq!(code(&e), la::refuse::NOT_PAYER);
}

#[test]
fn a_reading_from_another_sentry_is_not_this_attestations() {
    let mut w = World::new();
    let lock1 = Lock { entries: vec![entry("log", "0.4.10", 0xb2)], ..Lock::default() };
    let att = w.attest(&lock1, 1, false).unwrap();
    // A second sentry of the same program, another admin, the same seats.
    let admin2 = Keypair::new();
    w.svm.airdrop(&admin2.pubkey(), 1_000_000_000).unwrap();
    let sentry2 = Address::find_program_address(&[rs::layout::sentry::SEED, admin2.pubkey().as_ref()], &w.sentry_program).0;
    let mut d = w.svm.get_account(&w.sentry).unwrap();
    d.data[rs::layout::sentry::ADMIN..rs::layout::sentry::ADMIN + 32].copy_from_slice(admin2.pubkey().as_ref());
    w.svm.set_account(sentry2, d).unwrap();
    let (s1, p1) = (w.sentry, w.payer.insecure_clone());
    w.sentry = sentry2;
    let sr = w.record(&p1, "log", "0.4.10", 0, &[0xb2; 32], &p1.pubkey()).unwrap();
    w.sentry = s1;
    let t = token_acct(&mut w.svm, &p1.pubkey(), 0);
    assert_eq!(code(&w.fill(att, sr, t, 0).unwrap_err()), la::refuse::SENTRY);
}

#[test]
fn create_refuses_a_subject_that_is_not_the_program_and_a_seal_before_every_entry() {
    let mut w = World::new();
    let plain = Address::new_unique();
    w.svm.airdrop(&plain, 1_000_000).unwrap();
    w.subject = plain;
    assert_eq!(code(&w.attest(&lock3(), 1, false).unwrap_err()), la::refuse::PROGRAM, "not executable");
    w.subject = Address::new_from_array([0xc0; 32]);
    // Posting only part of the lockfile.
    let lock = lock3();
    let att = Keypair::new();
    let len = AttIx::account_len(&lock);
    let lamports = w.svm.minimum_balance_for_rent_exemption(len);
    let p = w.payer.pubkey();
    let mut alloc = vec![0u8; 4];
    alloc.extend(lamports.to_le_bytes());
    alloc.extend((len as u64).to_le_bytes());
    alloc.extend(w.att_ix.program.as_ref());
    let create_account =
        Instruction { program_id: SYSTEM, accounts: vec![AccountMeta::new(p, true), AccountMeta::new(att.pubkey(), true)], data: alloc };
    let seats = w.seats.clone();
    let terms = lf::Terms { subject: w.subject, quorum: 1, seats: &seats, bounty: BOUNTY, deadline_slots: DEADLINE, watch: lf::Watch::default() };
    let create = w.att_ix.create(p, att.pubkey(), w.sentry, program_data(&w.subject), None, &terms, &lock);
    let payer = w.payer.insecure_clone();
    w.send(&[create_account, create], &payer, &[&att]).unwrap();
    let first = Lock { entries: lock.entries[..2].to_vec(), ..Lock::default() };
    w.send(&[w.att_ix.post(p, att.pubkey(), &first.post_batches(900)[0])], &payer, &[]).unwrap();
    assert_eq!(code(&w.seal(att.pubkey()).unwrap_err()), la::refuse::INCOMPLETE);
    let d = w.view(&att.pubkey());
    let slot = u64::from_le_bytes(d[L::DEPLOY_SLOT..L::DEPLOY_SLOT + 8].try_into().unwrap());
    let pd = w.svm.get_account(&program_data(&w.subject)).unwrap().data;
    assert_eq!(slot, u64::from_le_bytes(pd[4..12].try_into().unwrap()), "the ProgramData's deploy slot");
}

/// The `sol` workspace's own `Cargo.lock`, posted and sealed, then one reading counted: the cost of
/// each step, measured.
#[test]
fn a_real_lockfile_is_posted_sealed_and_filled_and_measured() {
    let text = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../Cargo.lock")).unwrap();
    let lock = lf::parse(&text).unwrap();
    let mut w = World::new();
    let len = AttIx::account_len(&lock);
    let t0 = std::time::Instant::now();
    let att = w.attest(&lock, 1, true).unwrap();
    let posts = lock.post_batches(900).len();
    let deposit_before = balance(&w.svm, &w.payer_token);
    let seal_cu = w.seal(att).unwrap();
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    let e = lock.entries[lock.entries.len() / 2].clone();
    let sr = w.record(&k, &e.krate, &e.version, 0, &e.checksum, &k.pubkey()).unwrap();
    let fill_cu = w.fill(att, sr, t, (lock.entries.len() / 2) as u16).unwrap();
    println!(
        "entries {} (others {}, paths {}), heap {} B, attestation {} B ({} lamports here), {} Post txs, seal {} CU (deposit {}), fill {} CU, {:.1} s",
        lock.entries.len(),
        lock.others.len(),
        lock.paths.len(),
        lock.heap_len(),
        len,
        w.svm.minimum_balance_for_rent_exemption(len),
        posts,
        seal_cu,
        deposit_before - balance(&w.svm, &w.payer_token),
        fill_cu,
        t0.elapsed().as_secs_f64()
    );
    let d = w.view(&att);
    assert_eq!(View::new(&d).unwrap().a32(L::DIGEST), lock.digest());
    assert_eq!(balance(&w.svm, &t), BOUNTY);
    println!(
        "seat reading {} B ({} lamports here), artifact {} B",
        rs::layout::seat_reading::LEN,
        w.svm.minimum_balance_for_rent_exemption(rs::layout::seat_reading::LEN),
        rs::layout::artifact::LEN
    );
}

const FLAG_BOUNTY: u64 = 300_000;
const POOL: u64 = 1_000_000;
const WATCH: u64 = 20_000;

/// lock3, quorum 1, a watch pool; every entry present: COMPLETE.
fn complete_watched(w: &mut World) -> Address {
    w.watch = lf::Watch { flag_bounty: FLAG_BOUNTY, pool: POOL, slots: WATCH, osv_sentry: Some(w.osv_sentry) };
    let lock = lock3();
    let att = w.attest(&lock, 1, false).unwrap();
    let before = balance(&w.svm, &w.payer_token);
    w.seal(att).unwrap();
    assert_eq!(before - balance(&w.svm, &w.payer_token), 3 * BOUNTY + POOL, "the readings and the pool");
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    for (i, e) in lock.entries.iter().enumerate() {
        let sr = w.record(&k, &e.krate, &e.version, 0, &e.checksum, &k.pubkey()).unwrap();
        w.fill(att, sr, t, i as u16).unwrap();
    }
    assert_eq!(View::new(&w.view(&att)).unwrap().state(), la::COMPLETE);
    att
}

fn flag_view(w: &World, att: &Address, index: u16, kind: u8) -> Vec<u8> {
    w.svm.get_account(&w.att_ix.flag_address(att, index, kind)).unwrap().data
}

#[test]
fn a_yank_and_an_advisory_are_flagged_their_requesters_paid_and_the_attestation_stays_complete() {
    let mut w = World::new();
    let att = complete_watched(&mut w);
    let (r1, r2) = (Address::new_unique(), Address::new_unique());
    let (t1, t2) = (token_acct(&mut w.svm, &r1, 0), token_acct(&mut w.svm, &r2, 0));
    // log 0.4.10 yanked, read by seat 1 for r1.
    let yank = w.fulfilled_y("log", "0.4.10", 1, &[0xb2; 32], &r1, b"true", NOW as u64 - 100);
    assert_eq!(code(&w.flag(att, 1, la::YANKED, yank, &[t2]).unwrap_err()), la::refuse::TOKEN, "the reading's requester, not anyone's");
    let cu = w.flag(att, 1, la::YANKED, yank, &[t1]).unwrap();
    println!("flag (yanked, creating the flag, paying) {cu} CU");
    assert_eq!(balance(&w.svm, &t1), FLAG_BOUNTY);
    // serde 1.0.215: OSV lists an advisory, read by seat 2 for r2.
    let adv = w.osv("serde", "1.0.215", 2, &r2, Some(b"RUSTSEC-2026-0009"), NOW as u64 - 50);
    let cu = w.flag(att, 2, la::ADVISORY, adv, &[t2]).unwrap();
    println!("flag (advisory, creating the flag, paying) {cu} CU");
    assert_eq!(balance(&w.svm, &t2), FLAG_BOUNTY);
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!((v.state(), v.u64(L::FLAG_PAID)), (la::COMPLETE, 2 * FLAG_BOUNTY), "an advisory is not a mismatch");
    assert_eq!(u32::from_le_bytes(d[L::N_FLAGS..L::N_FLAGS + 4].try_into().unwrap()), 2);
    let f = flag_view(&w, &att, 2, la::ADVISORY);
    let fv = la::FlagView::new(&f).unwrap();
    assert_eq!((fv.confirmed(), fv.id(), fv.attestation(), fv.index()), (true, &b"RUSTSEC-2026-0009"[..], att.to_bytes(), 2));
    assert_eq!(fv.evidence(2).map(|e| (e.0, e.1, e.2)), Some((adv.to_bytes(), r2.to_bytes(), NOW as u64 - 50)));
    let listed: Vec<_> = (0..3u16)
        .flat_map(|i| [la::YANKED, la::ADVISORY].map(|k| (i, k)))
        .filter(|&(i, k)| w.svm.get_account(&w.att_ix.flag_address(&att, i, k)).is_some_and(|a| a.owner == w.att_ix.program))
        .map(|(i, k)| (i, lf::kind_name(k)))
        .collect();
    assert_eq!(listed, [(1, "YANKED"), (2, "ADVISORY")]);
    // Withdrawn and un-yanked later: recorded as the latest, the flags stay.
    let clean = w.osv("serde", "1.0.215", 0, &r1, None, NOW as u64 - 10);
    w.flag(att, 2, la::ADVISORY, clean, &[]).unwrap();
    let unyank = w.fulfilled_y("log", "0.4.10", 0, &[0xb2; 32], &r2, b"false", NOW as u64 - 10);
    w.flag(att, 1, la::YANKED, unyank, &[]).unwrap();
    for (i, k) in [(1, la::YANKED), (2, la::ADVISORY)] {
        let f = flag_view(&w, &att, i, k);
        let fv = la::FlagView::new(&f).unwrap();
        assert!(fv.confirmed() && !fv.latest_listed(), "{i}");
    }
    assert_eq!((balance(&w.svm, &t1), balance(&w.svm, &t2)), (FLAG_BOUNTY, FLAG_BOUNTY), "paid once");
    // A clean reading with no flag to note, and a reading that adds nothing, are refused.
    let clean0 = w.osv("anyhow", "1.0.93", 0, &r1, None, NOW as u64 - 10);
    assert_eq!(code(&w.flag(att, 0, la::ADVISORY, clean0, &[]).unwrap_err()), la::refuse::NOTHING_NEW);
    assert_eq!(code(&w.flag(att, 1, la::YANKED, yank, &[t1]).unwrap_err()), la::refuse::NOTHING_NEW);
}

#[test]
fn a_flag_is_tied_to_the_entry_by_the_template_and_to_the_sources_keys_and_seats() {
    let mut w = World::new();
    let att = complete_watched(&mut w);
    let r = Address::new_unique();
    let t = token_acct(&mut w.svm, &r, 0);
    // An advisory for another version (the body names it): its template is not entry 2's.
    let other = w.osv("serde", "1.0.214", 1, &r, Some(b"RUSTSEC-2026-0009"), NOW as u64 - 5);
    assert_eq!(code(&w.flag(att, 2, la::ADVISORY, other, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // log's yank offered for serde.
    let yank = w.fulfilled_y("log", "0.4.10", 1, &[0xb2; 32], &r, b"true", NOW as u64 - 5);
    assert_eq!(code(&w.flag(att, 2, la::YANKED, yank, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // A crates.io reading as an advisory, through the crates.io sentry: not the OSV sentry.
    let s = Keypair::new();
    w.svm.airdrop(&s.pubkey(), 1_000_000_000).unwrap();
    let ix = w.att_ix.flag(s.pubkey(), att, 1, la::ADVISORY, w.sentry, yank, &[t]);
    assert_eq!(code(&w.send(&[ix], &s, &[]).unwrap_err()), la::refuse::SENTRY);
    // An OSV reading offered as a yank.
    let adv = w.osv("log", "0.4.10", 1, &r, Some(b"RUSTSEC-2026-0009"), NOW as u64 - 5);
    assert_eq!(code(&w.flag(att, 1, la::YANKED, adv, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // A seat the attestation does not accept, though the sentry might.
    w.seats.push(Address::new_unique());
    let stranger = w.osv("log", "0.4.10", 3, &r, Some(b"RUSTSEC-2026-0009"), NOW as u64 - 5);
    assert_eq!(code(&w.flag(att, 1, la::ADVISORY, stranger, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // A request account at an address that is not its own.
    let mut acct = w.svm.get_account(&adv).unwrap();
    acct.data[rq::NONCE] ^= 1;
    let moved = Address::new_unique();
    w.svm.set_account(moved, acct).unwrap();
    assert_eq!(code(&w.flag(att, 1, la::ADVISORY, moved, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // No OSV sentry named: advisories are not flagged.
    w.watch.osv_sentry = None;
    let att2 = w.attest(&lock3(), 1, false).unwrap();
    assert_eq!(code(&w.flag(att2, 1, la::ADVISORY, adv, &[t]).unwrap_err()), la::refuse::KIND);
    assert_eq!(balance(&w.svm, &t), 0);
}

#[test]
fn the_watch_pool_stays_for_keepers_until_the_watch_ends() {
    let mut w = World::new();
    let att = complete_watched(&mut w);
    let escrow = w.att_ix.escrow(&att);
    assert_eq!(balance(&w.svm, &escrow), POOL);
    let s = Keypair::new();
    w.svm.airdrop(&s.pubkey(), 1_000_000_000).unwrap();
    let payer = w.payer.insecure_clone();
    assert_eq!(code(&w.send(&[w.att_ix.close(payer.pubkey(), att, w.payer_token)], &payer, &[]).unwrap_err()), la::refuse::NOT_YET);
    // Reclaim of a COMPLETE attestation returns anything beyond the pool's rest.
    let before = balance(&w.svm, &w.payer_token);
    w.send(&[w.att_ix.reclaim(att, w.payer_token)], &s, &[]).unwrap();
    assert_eq!((balance(&w.svm, &w.payer_token) - before, balance(&w.svm, &escrow)), (0, POOL));
    let r = Address::new_unique();
    let t = token_acct(&mut w.svm, &r, 0);
    let yank = w.fulfilled_y("log", "0.4.10", 0, &[0xb2; 32], &r, b"true", NOW as u64 - 5);
    w.flag(att, 1, la::YANKED, yank, &[t]).unwrap();
    w.warp(WATCH + 1);
    // After the watch: flags are recorded unpaid, the rest goes back, the attestation closes.
    let adv = w.osv("anyhow", "1.0.93", 0, &r, Some(b"GHSA-r6v5-fh4h-64xc"), NOW as u64 - 5);
    w.flag(att, 0, la::ADVISORY, adv, &[t]).unwrap();
    assert_eq!(balance(&w.svm, &t), FLAG_BOUNTY);
    let before = balance(&w.svm, &w.payer_token);
    w.send(&[w.att_ix.reclaim(att, w.payer_token)], &s, &[]).unwrap();
    assert_eq!(balance(&w.svm, &w.payer_token) - before, POOL - FLAG_BOUNTY);
    w.send(&[w.att_ix.close(payer.pubkey(), att, w.payer_token)], &payer, &[]).unwrap();
    assert!(w.svm.get_account(&w.att_ix.flag_address(&att, 1, la::YANKED)).is_some(), "flags outlive the attestation");
}
