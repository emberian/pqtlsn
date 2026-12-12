//! The lockfile attestation (`sol/lockfile`) with the registry sentry (`sol/sentry`) in LiteSVM:
//! both programs built for SBF v3 against the base program id `[0x9d; 32]`
//! (`SOL_PQTLSN_BASE_PROGRAM=BcGQUH7bqpdZuDGgUuDFgSAmKw2bjynjj4e29g34JJdz cargo-build-sbf --arch v3
//! --sbf-out-dir ../target/deploy/litesvm` in each, as `.github/workflows/ci.yml` builds them), a
//! DREGG-shaped mint, and FULFILLED sol-pqtlsn request accounts placed at their addresses, with
//! the base program's attestation records of attested seats placed beside them (the sentry's
//! reading checks are its own tests'; what is tested here is what the readings do to an
//! attestation and who is paid). The subject is this repository's example consumer, loaded as an upgradeable program.

mod common;

use common::*;
use litesvm::LiteSVM;
use pqtlsn_crypto::hex;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_lockfile_attestation::{self as la, layout as L, View};
use pqtlsn_registry_sentry as rs;
use pqtlsn_sol_client::lockfile::{self as lf, AttIx, Entry, Lock};
use pqtlsn_sol_client::sentry::{Lists, SentryIx};
use pqtlsn_sol_client::{pda, program_data, token, DREGG_MINT_MAINNET, SYSTEM, TOKEN_2022};
use pqtlsn_sol_extract::{TYPE_BOOL, TYPE_STRING};
use pqtlsn_sol_seat::soltx;
use pqtlsn_sol_wire::accept::Floors;
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::attest::{attestation as at, INTEL_ROOT, MEASUREMENT_VERSION, PLATFORM_TDX};
use solana_keypair::Keypair;
use std::path::PathBuf;

const HOST: &[u8] = b"crates.io";
const SPKI: [u8; 32] = [0x3a; 32];
const NOW: i64 = 1_796_930_728;
const BOUNTY: u64 = 2_000_000;
const DEADLINE: u64 = 5_000;
const CREATED: &[u8] = b"2024-11-11T21:04:04.377510Z";
const OSV_HOST: &[u8] = b"api.osv.dev";
const OSV_SPKI: [u8; 32] = [0x05; 32];
/// The measurement of the seat image both sentries accept attested seats by.
const MEASURED: [u8; 32] = [0x6d; 32];
/// The floors they take it at: evaluation 17 or later, SWHardeningNeeded included.
const FLOORS: Floors = Floors { max_status: 1, min_tcb_eval: 17, min_tcb_date: 0 };

fn so(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../target/deploy/litesvm/{name}.so"))
}

fn token_acct(svm: &mut Svm, owner: &Address, amount: u64) -> Address {
    let a = unique();
    svm.set_account(a, account(&TOKEN_2022, 10_000_000, token::account(&DREGG_MINT_MAINNET, owner, amount))).unwrap();
    a
}

fn balance(svm: &Svm, a: &Address) -> u64 {
    svm.get_account(a).map_or(0, |x| token::amount(&x.data))
}

struct World {
    svm: Svm,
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
    /// Seat addresses, by index: the first `listed` are the ones the sentries and (by default)
    /// attestations list by address; later ones are seats nobody listed (attested ones among them,
    /// `attested_seat`).
    seats: Vec<Address>,
    listed: usize,
    /// What an attestation `attest` creates accepts beside the listed seats.
    measurements: Vec<[u8; 32]>,
    provers: Vec<Address>,
    /// The submitter of the readings made from now on (`None`: the requester, proving itself).
    prover: Option<Address>,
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
        let mut svm = Svm(LiteSVM::new());
        let sentry_program = [0x5e; 32];
        let lockfile_program = [0x1f; 32];
        svm.add_program_from_file(sentry_program, so("pqtlsn_registry_sentry")).expect("sentry .so");
        svm.add_program_from_file(lockfile_program, so("pqtlsn_lockfile_attestation")).expect("lockfile .so");
        let subject = [0xc0; 32];
        svm.add_program_from_file(subject, so("pqtlsn_sol_consumer")).expect("consumer .so");
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = NOW;
        svm.set_sysvar(&clock);
        let mint = DREGG_MINT_MAINNET;
        svm.set_account(mint, account(&TOKEN_2022, 10_000_000, token::mint(&mint, 10_000_000_000_000))).unwrap();
        let (admin, payer) = (Keypair::new(), Keypair::new());
        for k in [&admin, &payer] {
            svm.airdrop(&k.pubkey(), 100_000_000_000).unwrap();
        }
        // Enough for the deposit of a lockfile of the most entries the program takes, at quorum 1
        // (the real lockfile's test posts this workspace's `Cargo.lock`, which grows).
        let payer_token = token_acct(&mut svm, &payer.pubkey(), la::layout::MAX_ENTRIES as u64 * BOUNTY);
        // The payer is the subject's upgrade authority.
        let pd = program_data(&subject);
        let mut a = svm.get_account(&pd).unwrap();
        a.data[12] = 1;
        a.data[13..45].copy_from_slice(&payer.pubkey());
        svm.set_account(pd, a).unwrap();
        let sentry = pda(&[rs::layout::sentry::SEED, &admin.pubkey()], &sentry_program);
        let seats = (0..3).map(|_| unique()).collect();
        let mut w = World {
            svm,
            sol: [0x9d; 32],
            sentry_program,
            sentry,
            att_ix: AttIx { program: lockfile_program, mint, base: [0x9d; 32] },
            admin,
            payer,
            payer_token,
            subject,
            seats,
            listed: 3,
            measurements: vec![],
            provers: vec![],
            prover: None,
            nonce: 1,
            osv_sentry: [0; 32],
            watch: lf::Watch::default(),
        };
        // Both sentries accept the three seats by address, and any attested seat running MEASURED.
        let lists = Lists { seats: w.seats.clone(), measurements: vec![MEASURED], floors: FLOORS, provers: vec![] };
        let terms = pqtlsn_sol_client::sentry::terms(3600, &[SPKI], &lists).unwrap();
        let admin = w.admin.insecure_clone();
        let six = w.sentry_ix();
        w.send(&[six.init(admin.pubkey(), rs::SOURCE_CRATES_IO, HOST, &terms)], &admin, &[]).unwrap();
        // The OSV sentry: another creator, source OSV, OSV's name and key.
        let osv_admin = Keypair::new();
        w.svm.airdrop(&osv_admin.pubkey(), 1_000_000_000).unwrap();
        w.osv_sentry = pda(&[rs::layout::sentry::SEED, &osv_admin.pubkey()], &sentry_program);
        let terms = pqtlsn_sol_client::sentry::terms(3600, &[OSV_SPKI], &lists).unwrap();
        w.send(&[six.init(osv_admin.pubkey(), rs::SOURCE_OSV, OSV_HOST, &terms)], &osv_admin, &[]).unwrap();
        w
    }

    fn sentry_ix(&self) -> SentryIx {
        SentryIx { program: self.sentry_program, base: self.sol }
    }

    /// A new seat nobody lists, attested: the base program's attestation record of it placed at
    /// its address, running `measurement`, appraised at evaluation `eval`, under Intel's root (the
    /// root of a base program at any id but the test-root one). Its index in `seats`.
    fn attested_seat(&mut self, measurement: [u8; 32], eval: u32) -> usize {
        let seat = unique();
        let (rec, bump) = soltx::find_program_address(&[pqtlsn_sol_wire::attest::ATTEST_SEED, &seat], &self.sol).unwrap();
        let mut a = vec![0u8; at::LEN];
        a[..8].copy_from_slice(&at::MAGIC);
        a[at::SEAT..at::SEAT + 32].copy_from_slice(&seat);
        a[at::PLATFORM] = PLATFORM_TDX;
        a[at::MEASUREMENT_VERSION] = MEASUREMENT_VERSION;
        a[at::MEASUREMENT..at::MEASUREMENT + 32].copy_from_slice(&measurement);
        a[at::ROOT..at::ROOT + 32].copy_from_slice(&INTEL_ROOT);
        a[at::TCB_EVAL..at::TCB_EVAL + 4].copy_from_slice(&eval.to_le_bytes());
        a[at::BUMP] = bump;
        self.svm.set_account(rec, account(&self.sol, 10_000_000, a)).unwrap();
        self.seats.push(seat);
        self.seats.len() - 1
    }

    /// The crates.io sentry's admin replaces its terms with `lists`.
    fn set_terms(&mut self, lists: &Lists) -> Result<u64, String> {
        let terms = pqtlsn_sol_client::sentry::terms(3600, &[SPKI], lists)?;
        let admin = self.admin.insecure_clone();
        let ix = self.sentry_ix().set_terms(admin.pubkey(), &terms);
        self.send(&[ix], &admin, &[])
    }

    fn send(&mut self, ixs: &[Instruction], fee_payer: &Keypair, extra: &[&Keypair]) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let [limit, _] = soltx::compute_budget(1_400_000, 0);
        let mut all = vec![limit];
        all.extend_from_slice(ixs);
        let tx = legacy_tx(&all, fee_payer, extra, self.svm.latest_blockhash());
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
        if self.svm.get_account(&art).is_some_and(|a| raw(&a.owner) == self.sentry_program) {
            return;
        }
        let mut d = vec![2u8, krate.len() as u8];
        d.extend(krate.as_bytes());
        d.push(version.len() as u8);
        d.extend(version.as_bytes());
        let accounts = vec![
            AccountMeta::writable_signer(self.payer.pubkey()),
            AccountMeta::readonly(self.sentry),
            AccountMeta::writable(art),
            AccountMeta::readonly(SYSTEM),
        ];
        let p = self.payer.insecure_clone();
        self.send(&[Instruction { program: self.sentry_program, accounts, data: d }], &p, &[]).unwrap();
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
            soltx::find_program_address(&[pqtlsn_sol_wire::account::REQUEST_SEED, requester, &nonce.to_le_bytes()], &self.sol).unwrap();
        let q = rs::queries(rs::SOURCE_CRATES_IO).unwrap();
        let n = rs::N_QUERIES;
        let results = rq::HEAD_LEN + n * rq::QUERY_STRIDE;
        let mut d = vec![0u8; results + (n - 1) * rq::RESULT_ROW_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::FULFILLED;
        d[rq::BUMP] = bump;
        d[rq::N_QUERIES] = n as u8;
        d[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(requester);
        d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&self.prover.unwrap_or(*requester));
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&self.seats[seat]);
        let sid = pqtlsn_wire::digest::server_id(&Keccak256, HOST, &SPKI).unwrap();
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
        self.svm.set_account(addr, account(&self.sol, 10_000_000, d)).unwrap();
        addr
    }

    /// An OSV reading of (crate, version) by seat `seat`, asked for by `requester`, at `date`:
    /// FULFILLED naming advisory `id`, or (None) UNANSWERED with `/vulns/0/id` absent; the address.
    fn osv(&mut self, krate: &str, version: &str, seat: usize, requester: &Address, id: Option<&[u8]>, date: u64) -> Address {
        self.nonce += 1;
        let nonce = self.nonce;
        let (addr, bump) =
            soltx::find_program_address(&[pqtlsn_sol_wire::account::REQUEST_SEED, requester, &nonce.to_le_bytes()], &self.sol).unwrap();
        let results = rq::HEAD_LEN + rq::QUERY_STRIDE;
        let mut d = vec![0u8; results];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::BUMP] = bump;
        d[rq::N_QUERIES] = 1;
        d[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(requester);
        d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&self.prover.unwrap_or(*requester));
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&self.seats[seat]);
        let sid = pqtlsn_wire::digest::server_id(&Keccak256, OSV_HOST, &OSV_SPKI).unwrap();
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
        self.svm.set_account(addr, account(&self.sol, 10_000_000, d)).unwrap();
        addr
    }

    /// `Flag` sent by a stranger, paying `tokens` if it confirms.
    fn flag(&mut self, att: Address, index: u16, kind: u8, request: Address, tokens: &[Address]) -> Result<u64, String> {
        let stranger = Keypair::new();
        self.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
        let source = if kind == la::ADVISORY { self.osv_sentry } else { self.sentry };
        let seat: Address = self.svm.get_account(&request).unwrap().data[rq::SEAT..rq::SEAT + 32].try_into().unwrap();
        self.send(&[self.att_ix.flag(stranger.pubkey(), att, index, kind, source, request, seat, tokens)], &stranger, &[])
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
        let prover = self.prover.unwrap_or(*requester);
        let sr = lf::seat_reading(&self.sentry_program, &art, &self.seats[seat], &prover);
        let ix = self.sentry_ix().record(keeper.pubkey(), self.sentry, art, req, self.seats[seat], Some(prover));
        let cu = self.send(&[ix], keeper, &[])?;
        println!("record with the seat's reading {cu} CU");
        Ok(sr)
    }

    /// Create and post `lock`, the payer signing as the subject's upgrade authority when `signed`.
    fn attest(&mut self, lock: &Lock, quorum: u8, signed: bool) -> Result<Address, String> {
        let att = Keypair::new();
        let len = AttIx::account_len(lock, quorum);
        let lamports = self.svm.minimum_balance_for_rent_exemption(len);
        let p = self.payer.pubkey();
        let mut alloc = vec![0u8; 4];
        alloc.extend(lamports.to_le_bytes());
        alloc.extend((len as u64).to_le_bytes());
        alloc.extend(self.att_ix.program);
        let create_account =
            Instruction { program: SYSTEM, accounts: vec![AccountMeta::writable_signer(p), AccountMeta::writable_signer(att.pubkey())], data: alloc };
        let lists = Lists {
            seats: self.seats[..self.listed.min(self.seats.len())].to_vec(),
            measurements: self.measurements.clone(),
            floors: FLOORS,
            provers: self.provers.clone(),
        };
        let terms = lf::Terms { subject: self.subject, quorum, lists: &lists, bounty: BOUNTY, deadline_slots: DEADLINE, watch: self.watch };
        let create = self.att_ix.create(p, att.pubkey(), self.sentry, program_data(&self.subject), signed.then_some(p), &terms, lock)?;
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
    let requester = unique();
    let sr = w.record(&keeper, "serde", "1.0.215", 1, &[0xc3; 32], &requester).unwrap();
    let a = w.svm.get_account(&sr).unwrap();
    assert_eq!(raw(&a.owner), w.sentry_program);
    let got = rs::SeatReading::from_bytes(&a.data).unwrap();
    assert_eq!((got.requester, got.reading.seat, got.reading.checksum), (requester, w.seats[1], [0xc3; 32]));
    assert_eq!(got.key, rs::artifact_key(&Keccak256, b"serde", b"1.0.215"));
    assert_eq!((got.sentry, got.artifact), (w.sentry, w.artifact("serde", "1.0.215")));
    // A second reading from the same seat through the same prover leaves the first; the artifact
    // compares it as before.
    let other = unique();
    w.prover = Some(requester);
    w.record(&keeper, "serde", "1.0.215", 1, &[0xc3; 32], &other).unwrap();
    w.prover = None;
    assert_eq!(rs::SeatReading::from_bytes(&w.svm.get_account(&sr).unwrap().data).unwrap().requester, requester);
    let art = w.svm.get_account(&w.artifact("serde", "1.0.215")).unwrap().data;
    assert_eq!(rs::History::read(&art).unwrap().count, 2);
    // A seat reading at another seat's address is refused.
    w.track("log", "0.4.10");
    let req = w.fulfilled("log", "0.4.10", 0, &[0xb2; 32], &requester);
    let art = w.artifact("log", "0.4.10");
    for wrong in [lf::seat_reading(&w.sentry_program, &art, &w.seats[2], &requester), lf::seat_reading(&w.sentry_program, &art, &w.seats[0], &other)]
    {
        let mut ix = w.sentry_ix().record(keeper.pubkey(), w.sentry, art, req, w.seats[0], Some(requester));
        ix.accounts[6] = AccountMeta::writable(wrong);
        let e = w.send(&[ix], &keeper, &[]).unwrap_err();
        assert!(e.contains("InvalidSeeds"), "another seat's or another prover's address: {e}");
    }
    // The seat's attestation account must be the one at its address, whether it exists or not:
    // nobody records a reading with an attested seat's record left out.
    let mut ix = w.sentry_ix().record(keeper.pubkey(), w.sentry, art, req, w.seats[0], Some(requester));
    ix.accounts[4] = AccountMeta::readonly(unique());
    assert_eq!(code(&w.send(&[ix], &keeper, &[]).unwrap_err()), rs::refuse::ACCOUNT);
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
    assert_eq!((v.a32(L::SUBJECT), v.a32(L::PAYER)), (w.subject, w.payer.pubkey()));
    assert_eq!((d[L::AUTHORITY_SIGNED], v.a32(L::AUTHORITY)), (1, w.payer.pubkey()));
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
    assert_eq!(v.a32(L::FAIL_ADDRESS), bad);
    assert_eq!(
        rs::SeatReading::from_bytes(&d[L::FAIL_READING..L::FAIL_READING + rs::layout::seat_reading::LEN]).unwrap().reading.checksum,
        [0xee; 32]
    );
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
    forged.owner = sdk(&unique());
    let f = unique();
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
    let sentry2 = pda(&[rs::layout::sentry::SEED, &admin2.pubkey()], &w.sentry_program);
    let mut d = w.svm.get_account(&w.sentry).unwrap();
    d.data[rs::layout::sentry::ADMIN..rs::layout::sentry::ADMIN + 32].copy_from_slice(&admin2.pubkey());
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
    let plain = unique();
    w.svm.airdrop(&plain, 1_000_000).unwrap();
    w.subject = plain;
    assert_eq!(code(&w.attest(&lock3(), 1, false).unwrap_err()), la::refuse::PROGRAM, "not executable");
    w.subject = [0xc0; 32];
    // Posting only part of the lockfile.
    let lock = lock3();
    let att = Keypair::new();
    let len = AttIx::account_len(&lock, 1);
    let lamports = w.svm.minimum_balance_for_rent_exemption(len);
    let p = w.payer.pubkey();
    let mut alloc = vec![0u8; 4];
    alloc.extend(lamports.to_le_bytes());
    alloc.extend((len as u64).to_le_bytes());
    alloc.extend(w.att_ix.program);
    let create_account =
        Instruction { program: SYSTEM, accounts: vec![AccountMeta::writable_signer(p), AccountMeta::writable_signer(att.pubkey())], data: alloc };
    let lists = Lists { seats: w.seats.clone(), ..Lists::default() };
    let terms = lf::Terms { subject: w.subject, quorum: 1, lists: &lists, bounty: BOUNTY, deadline_slots: DEADLINE, watch: lf::Watch::default() };
    let create = w.att_ix.create(p, att.pubkey(), w.sentry, program_data(&w.subject), None, &terms, &lock).unwrap();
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
    let len = AttIx::account_len(&lock, 1);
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
    let (r1, r2) = (unique(), unique());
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
    assert_eq!((fv.confirmed(), fv.id(), fv.attestation(), fv.index()), (true, &b"RUSTSEC-2026-0009"[..], att, 2));
    assert_eq!(fv.evidence(0).map(|e| (e.seat, e.request, e.requester, e.date)), Some((w.seats[2], adv, r2, NOW as u64 - 50)));
    let listed: Vec<_> = (0..3u16)
        .flat_map(|i| [la::YANKED, la::ADVISORY].map(|k| (i, k)))
        .filter(|&(i, k)| w.svm.get_account(&w.att_ix.flag_address(&att, i, k)).is_some_and(|a| raw(&a.owner) == w.att_ix.program))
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
    let r = unique();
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
    let ix = w.att_ix.flag(s.pubkey(), att, 1, la::ADVISORY, w.sentry, yank, w.seats[1], &[t]);
    assert_eq!(code(&w.send(&[ix], &s, &[]).unwrap_err()), la::refuse::SENTRY);
    // An OSV reading offered as a yank.
    let adv = w.osv("log", "0.4.10", 1, &r, Some(b"RUSTSEC-2026-0009"), NOW as u64 - 5);
    assert_eq!(code(&w.flag(att, 1, la::YANKED, adv, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // A seat the attestation does not accept, though the sentry might.
    w.seats.push(unique());
    let stranger = w.osv("log", "0.4.10", 3, &r, Some(b"RUSTSEC-2026-0009"), NOW as u64 - 5);
    assert_eq!(code(&w.flag(att, 1, la::ADVISORY, stranger, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // A request account at an address that is not its own.
    let mut acct = w.svm.get_account(&adv).unwrap();
    acct.data[rq::NONCE] ^= 1;
    let moved = unique();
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
    let r = unique();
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

// --- seats accepted by measurement, provers, and the brake -----------------------------------

/// A keeper with a DREGG account; both.
fn keeper(w: &mut World) -> (Keypair, Address) {
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    (k, t)
}

/// The seat reading at `sr`.
fn seat_reading(w: &World, sr: &Address) -> rs::SeatReading {
    rs::SeatReading::from_bytes(&w.svm.get_account(sr).unwrap().data).unwrap()
}

/// The goal: a seat nobody ever listed by address, attested under a listed measurement, has its
/// reading recorded by the sentry (its appraisal kept beside it) and counted by an attestation
/// that lists the measurement, and the reading's requester is paid the bounty. The same TD
/// rebooted is a new seat at a new address with a new record: its readings count the same way,
/// with no list edited anywhere. A seat reading's rent goes back to whoever paid it, and to nobody
/// else.
#[test]
fn an_attested_seat_nobody_listed_counts_and_is_paid_and_its_reboot_needs_no_edit() {
    let mut w = World::new();
    w.measurements = vec![MEASURED];
    let lock = lock3();
    let att = w.attest(&lock, 1, false).unwrap();
    w.seal(att).unwrap();
    let (k, t) = keeper(&mut w);
    let sentry_before = w.svm.get_account(&w.sentry).unwrap().data;
    let x = w.attested_seat(MEASURED, 17);
    let sr = w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap();
    let got = seat_reading(&w, &sr);
    assert_eq!((got.reading.seat, got.reading.appraisal.map(|a| (a.measurement, a.tcb_eval))), (w.seats[x], Some((MEASURED, 17))));
    w.fill(att, sr, t, 0).unwrap();
    assert_eq!(balance(&w.svm, &t), BOUNTY, "the reading's requester is paid");
    // Rebooted: a new seat, a new record, the same measurement; nobody edits anything.
    let y = w.attested_seat(MEASURED, 17);
    assert_ne!(w.seats[x], w.seats[y]);
    let sr2 = w.record(&k, "log", "0.4.10", y, &[0xb2; 32], &k.pubkey()).unwrap();
    w.fill(att, sr2, t, 1).unwrap();
    assert_eq!(balance(&w.svm, &t), 2 * BOUNTY);
    assert_eq!(w.svm.get_account(&w.sentry).unwrap().data, sentry_before, "the sentry's terms were never edited");
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!((v.entry(0).unwrap().counted, v.entry(1).unwrap().counted), (&w.seats[x][..], &w.seats[y][..]), "each seat counted as itself");
    // The seat reading's rent: its payer takes it back; anyone else is refused.
    let six = w.sentry_ix();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert_eq!(code(&w.send(&[six.close_reading(stranger.pubkey(), sr)], &stranger, &[]).unwrap_err()), rs::refuse::NOT_PAYER);
    let (before, rent) = (w.svm.get_balance(&k.pubkey()).unwrap(), w.svm.get_balance(&sr).unwrap());
    w.send(&[six.close_reading(k.pubkey(), sr)], &k, &[]).unwrap();
    assert_eq!(w.svm.get_balance(&k.pubkey()).unwrap(), before + rent - 5_000);
    assert_eq!(View::new(&w.view(&att)).unwrap().entry(0).unwrap().counted, &w.seats[x][..], "what was counted stays counted");
}

/// An attested seat running a measurement the sentry does not list is refused, and one appraised
/// below its floors; an attestation refuses a reading the sentry took by a measurement the
/// attestation does not list.
#[test]
fn an_unlisted_measurement_is_refused() {
    let mut w = World::new();
    let (k, t) = keeper(&mut w);
    let other = w.attested_seat([0x6e; 32], 17);
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", other, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::MEASUREMENT);
    let low = w.attested_seat(MEASURED, 16);
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", low, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::FLOOR);
    let never = w.seats.len();
    w.seats.push(unique());
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", never, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::SEAT, "not attested at all");
    // The sentry takes MEASURED; an attestation listing another measurement does not.
    w.measurements = vec![[0x6f; 32]];
    let att = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att).unwrap();
    let x = w.attested_seat(MEASURED, 17);
    let sr = w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap();
    assert_eq!(code(&w.fill(att, sr, t, 0).unwrap_err()), la::refuse::MEASUREMENT);
    assert_eq!(balance(&w.svm, &t), 0);
}

/// Terms that list provers take a reading only if its request's submitter is one of them: the
/// sentry's, and an attestation's, fixed at its creation.
#[test]
fn a_prover_list_refuses_another_submitter() {
    let mut w = World::new();
    let (k, t) = keeper(&mut w);
    let p = unique();
    let lists = Lists { seats: w.seats[..3].to_vec(), measurements: vec![MEASURED], floors: FLOORS, provers: vec![p] };
    w.set_terms(&lists).unwrap();
    let x = w.attested_seat(MEASURED, 17);
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::PROVER, "the keeper proved it");
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", 0, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::PROVER, "a listed seat too");
    w.prover = Some(p);
    let sr = w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap();
    assert_eq!(seat_reading(&w, &sr).reading.submitter, p);
    // An attestation listing another prover refuses that reading; one listing `p` counts it.
    w.measurements = vec![MEASURED];
    w.provers = vec![unique()];
    let att = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att).unwrap();
    assert_eq!(code(&w.fill(att, sr, t, 0).unwrap_err()), la::refuse::PROVER);
    w.provers = vec![p];
    let att = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att).unwrap();
    w.fill(att, sr, t, 0).unwrap();
    assert_eq!(balance(&w.svm, &t), BOUNTY);
}

/// Two attested seats running one listed measurement are two seats: each counts toward a quorum
/// of two, and each reading's requester is paid. The same seat does not count twice.
#[test]
fn two_attested_seats_each_count_toward_a_quorum_of_two() {
    let mut w = World::new();
    w.listed = 0;
    w.measurements = vec![MEASURED];
    let lock = Lock { entries: vec![entry("serde", "1.0.215", 0xc3)], ..Lock::default() };
    let att = w.attest(&lock, 2, false).unwrap();
    w.seal(att).unwrap();
    let ((k1, t1), (k2, t2)) = (keeper(&mut w), keeper(&mut w));
    let (a, b) = (w.attested_seat(MEASURED, 17), w.attested_seat(MEASURED, 20));
    let sa = w.record(&k1, "serde", "1.0.215", a, &[0xc3; 32], &k1.pubkey()).unwrap();
    w.fill(att, sa, t1, 0).unwrap();
    assert_eq!(code(&w.fill(att, sa, t1, 0).unwrap_err()), la::refuse::COUNTED);
    assert_eq!(View::new(&w.view(&att)).unwrap().state(), la::OPEN, "one seat of two");
    let sb = w.record(&k2, "serde", "1.0.215", b, &[0xc3; 32], &k2.pubkey()).unwrap();
    w.fill(att, sb, t2, 0).unwrap();
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!(v.state(), la::COMPLETE);
    assert_eq!(v.entry(0).unwrap().counted, &[w.seats[a], w.seats[b]].concat()[..]);
    assert_eq!((balance(&w.svm, &t1), balance(&w.svm, &t2)), (BOUNTY, BOUNTY));
}

/// The brake: the sentry's admin removes the measurement (or raises a floor). New readings from
/// seats running it are refused, old and new seats alike; what was recorded stays, and still
/// counts for an attestation whose own lists name the measurement.
#[test]
fn removing_the_measurement_stops_new_readings_and_keeps_old_ones() {
    let mut w = World::new();
    let (k, t) = keeper(&mut w);
    let x = w.attested_seat(MEASURED, 17);
    let old = w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap();
    // A floor raised above the seat's appraisal stops it.
    w.set_terms(&Lists {
        seats: w.seats[..3].to_vec(),
        measurements: vec![MEASURED],
        floors: Floors { min_tcb_eval: 18, ..FLOORS },
        provers: vec![],
    })
    .unwrap();
    assert_eq!(code(&w.record(&k, "log", "0.4.10", x, &[0xb2; 32], &k.pubkey()).unwrap_err()), rs::refuse::FLOOR);
    // The measurement removed: no seat running it records, a new one included.
    w.set_terms(&Lists { seats: w.seats[..3].to_vec(), ..Lists::default() }).unwrap();
    assert_eq!(code(&w.record(&k, "log", "0.4.10", x, &[0xb2; 32], &k.pubkey()).unwrap_err()), rs::refuse::MEASUREMENT);
    let y = w.attested_seat(MEASURED, 17);
    assert_eq!(code(&w.record(&k, "log", "0.4.10", y, &[0xb2; 32], &k.pubkey()).unwrap_err()), rs::refuse::MEASUREMENT);
    // What was recorded stays: the artifact's history and the seat's reading, appraisal and all.
    let art = w.svm.get_account(&w.artifact("anyhow", "1.0.93")).unwrap().data;
    assert_eq!(rs::History::read(&art).unwrap().first.seat, w.seats[x]);
    assert_eq!(seat_reading(&w, &old).reading.appraisal.map(|a| a.measurement), Some(MEASURED));
    w.measurements = vec![MEASURED];
    let att = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att).unwrap();
    w.fill(att, old, t, 0).unwrap();
    assert_eq!(balance(&w.svm, &t), BOUNTY, "an attestation's own lists decide what it counts");
}

/// A seat's reading is its first through each prover: a reading recorded first through a prover
/// the sentry takes and an attestation does not list never stands in the place of the same seat's
/// reading through a prover the attestation lists, which then counts (the attestation counts the
/// seat once). Without the prover in the seat reading's address, that first reading would block
/// the seat for the attestation until its payer closed it.
#[test]
fn a_first_reading_through_an_unlisted_prover_does_not_block_the_seat() {
    let mut w = World::new();
    let (k, t) = keeper(&mut w);
    let (stranger, listed) = (unique(), unique());
    w.provers = vec![listed];
    let att = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att).unwrap();
    // The sentry takes any prover: the stranger's reading is the seat's first.
    w.prover = Some(stranger);
    let first = w.record(&k, "anyhow", "1.0.93", 0, &[0xa1; 32], &k.pubkey()).unwrap();
    assert_eq!(code(&w.fill(att, first, t, 0).unwrap_err()), la::refuse::PROVER);
    // Through the listed prover: the same seat's reading at its own address, which counts.
    w.prover = Some(listed);
    let second = w.record(&k, "anyhow", "1.0.93", 0, &[0xa1; 32], &k.pubkey()).unwrap();
    assert_ne!(first, second);
    assert_eq!((seat_reading(&w, &first).reading.submitter, seat_reading(&w, &second).reading.submitter), (stranger, listed));
    w.fill(att, second, t, 0).unwrap();
    assert_eq!(balance(&w.svm, &t), BOUNTY);
    let d = w.view(&att);
    assert_eq!(View::new(&d).unwrap().entry(0).unwrap().counted, &w.seats[0][..]);
}
