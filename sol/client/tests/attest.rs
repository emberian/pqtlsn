//! Attested seats in LiteSVM, with the secp256r1 precompile and v1 (4,096 B) transactions.
//!
//! * `real_intel_quote_*` and `real_pcs_*` load the production build (`SOL_PQTLSN_SO`, default
//!   `target/deploy/pqtlsn_sol_program.so`, Intel's root pinned). The first posts Intel's real
//!   collateral for Phala's up-to-date TDX quote the day after its issue and registers that quote
//!   for a seat it cannot bind (its REPORTDATA is Phala's): the program must run every check and
//!   refuse only the binding, which is the last check. That shows the chain verifies a real DCAP
//!   chain, and it measures CU and bytes.
//! * `test_pki_*` loads a build with `--features attest-test-root` (`SOL_PQTLSN_ATTEST_SO`, default
//!   `target/deploy/pqtlsn_sol_program_attest_test.so`), whose root is the test PKI's: the accept
//!   path, the account a consumer reads, the renewal rule and the refusals. That build serves
//!   attested seats at one program id only, `pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM`, an
//!   address nobody holds a key for (`sol/DEPLOY.md`); `test_pki_build_refuses_another_id` loads it
//!   elsewhere. Build it without `PQTLSN_TEST_ROOT_PROGRAM` in the environment:
//!   `SOL_PQTLSN_DREGG_MINT=<a test mint> cargo-build-sbf --manifest-path program/Cargo.toml
//!   --sbf-out-dir <dir> --features attest-test-root`.
//!
//! A quote binds the hash of a recent slot, which the program looks up in the `SlotHashes` sysvar.
//! LiteSVM starts with one entry and only `warp_to_slot` adds more, so [`W::at`] writes the sysvar
//! account itself: slots [`OLDEST_SLOT`] to [`NEWEST_SLOT`], each with [`slot_hash`].
//!
//! Each test prints a table: instruction, CU, transaction bytes. Lines starting `MEASURE` are the
//! figures quoted in the documents.

use litesvm::LiteSVM;
use pqtlsn_attest::host::{CollateralV3, HostSha};
use pqtlsn_attest::{binding, test_pki};
use pqtlsn_sol_client::{attest, v1_transaction, Ix};
use pqtlsn_sol_wire::attest::{self as wa, attestation as at};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::path::PathBuf;

const REAL_QUOTE: &[u8] = include_bytes!("../../../crates/pqtlsn-attest/tests/data/tdx_quote");
const REAL_COLLATERAL: &str = include_str!("../../../crates/pqtlsn-attest/tests/data/tdx_quote_collateral.json");
const GENESIS: [u8; 32] = [0x5e; 32];
const TEST_ROOT: [u8; 64] = pqtlsn_attest::TEST_ROOT_KEY;
const INTEL_ROOT: [u8; 64] = pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY;

/// The slot the test VM's clock starts at, and the slots its `SlotHashes` sysvar lists: as on a
/// validator, the newest is the slot before the current one.
const SLOT: u64 = 1_000;
const NEWEST_SLOT: u64 = SLOT - 1;
const OLDEST_SLOT: u64 = SLOT - 20;
const DAY: i64 = 86_400;

/// The hash the test VM's `SlotHashes` holds for `slot` (if it lists it).
fn slot_hash(slot: u64) -> [u8; 32] {
    pqtlsn_attest::Sha256::hashv(&HostSha, &[b"a slot hash of the test VM", &slot.to_le_bytes()])
}

fn so(var: &str, default: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy").join(default))
}

struct W {
    svm: LiteSVM,
    program: Address,
    owner: Keypair,
    rows: Vec<(String, u64, usize)>,
}

impl W {
    fn new(so: PathBuf, unix: i64) -> Self {
        Self::at(so, unix, Address::new_from_array([0x9d; 32]))
    }

    fn at(so: PathBuf, unix: i64, program: Address) -> Self {
        let mut svm = LiteSVM::new().with_precompiles();
        svm.add_program_from_file(program, &so)
            .unwrap_or_else(|e| panic!("load {}: {e:?} (build it: see sol/DEPLOY.md, attested seats)", so.display()));
        let owner = Keypair::new();
        svm.airdrop(&owner.pubkey(), 100_000_000_000).unwrap();
        let mut w = Self { svm, program, owner, rows: Vec::new() };
        w.set_clock(SLOT, unix);
        // The `SlotHashes` sysvar account as a validator serialises it: a count, then (slot, hash)
        // newest first, in an account of the sysvar's full size.
        let mut data = (NEWEST_SLOT - OLDEST_SLOT + 1).to_le_bytes().to_vec();
        for slot in (OLDEST_SLOT..=NEWEST_SLOT).rev() {
            data.extend(slot.to_le_bytes());
            data.extend(slot_hash(slot));
        }
        data.resize(20_488, 0);
        let sysvar_owner = Address::from_str_const("Sysvar1111111111111111111111111111111111111");
        let account = solana_account::Account { lamports: 1, data, owner: sysvar_owner, executable: false, rent_epoch: 0 };
        w.svm.set_account(Address::new_from_array(wa::SLOT_HASHES), account).unwrap();
        let held = w.svm.get_account(&Address::new_from_array(wa::SLOT_HASHES)).unwrap();
        assert_eq!(wa::newest_slot_hash(&held.data), Some((NEWEST_SLOT, slot_hash(NEWEST_SLOT))));
        assert_eq!(wa::slot_hash(&held.data, OLDEST_SLOT), Some(&slot_hash(OLDEST_SLOT)));
        w
    }

    fn set_clock(&mut self, slot: u64, unix: i64) {
        let mut clock: solana_clock::Clock = self.svm.get_sysvar();
        clock.slot = slot;
        clock.unix_timestamp = unix;
        self.svm.set_sysvar(&clock);
    }

    fn now(&self) -> i64 {
        self.svm.get_sysvar::<solana_clock::Clock>().unix_timestamp
    }

    fn send(&mut self, label: &str, ixs: &[Instruction]) -> Result<u64, (u64, String)> {
        let payer = self.owner.insecure_clone();
        self.send_as(label, ixs, &payer)
    }

    /// One v1 transaction of `ixs`, paid and signed by `payer` alone.
    fn send_as(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair) -> Result<u64, (u64, String)> {
        self.svm.expire_blockhash();
        let tx = v1_transaction(ixs, &[payer], self.svm.latest_blockhash()).map_err(|e| (0, e))?;
        let bytes = wincode::serialize(&tx).unwrap().len();
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                self.rows.push((label.to_string(), m.compute_units_consumed, bytes));
                Ok(m.compute_units_consumed)
            }
            Err(e) => {
                self.rows.push((format!("{label} (refused)"), e.meta.compute_units_consumed, bytes));
                Err((e.meta.compute_units_consumed, format!("{:?} {}", e.err, e.meta.logs.join("\n"))))
            }
        }
    }

    /// A funded key that owns nothing.
    fn stranger(&mut self) -> Keypair {
        let k = Keypair::new();
        self.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
        k
    }

    /// The owner's seat with Jorts key `pk` and link key hash `link`.
    fn seat(&mut self, pk: &[u8; 40], link: &[u8; 32]) -> Address {
        let ix = Ix::new(self.program);
        let create = ix.create_seat(self.owner.pubkey(), &GENESIS, pk, 1_000_000, link);
        self.send("CreateSeat", &[create]).unwrap();
        ix.pdas.seat(&self.owner.pubkey(), &GENESIS, pk, 1_000_000, link)
    }

    /// The `REPORTDATA` of a quote for the seat key `pk` and link key hash `link` on this program,
    /// binding `hash` as its slot hash.
    fn report_data(&self, pk: &[u8; 40], link: &[u8; 32], hash: &[u8; 32]) -> [u8; 64] {
        binding::report_data(&HostSha, &self.program.to_bytes(), &GENESIS, pk, link, hash)
    }

    /// A test-PKI quote for `(pk, link)` binding the hash of `slot`, and its collateral.
    fn quote(&self, pk: &[u8; 40], link: &[u8; 32], slot: u64, spec: &test_pki::Spec) -> (Vec<u8>, CollateralV3) {
        test_pki::make(&test_pki::Spec { report_data: self.report_data(pk, link, &slot_hash(slot)), ..spec.clone() })
    }

    /// `[precompile, RegisterAttestedSeat]` of a test-PKI quote, signed by `signer`.
    fn register(&self, signer: &Address, seat: &Address, quote: &[u8], link: &[u8; 32], endpoint: &[u8], slot: u64) -> Vec<Instruction> {
        attest::register(&self.program, signer, seat, quote, link, endpoint, slot, &TEST_ROOT).unwrap()
    }

    fn attestation(&self, seat: &Address) -> Vec<u8> {
        self.svm.get_account(&attest::attestation_address(&self.program, seat)).map(|a| a.data).unwrap_or_default()
    }

    /// Post `c` as `pqtlsn-sol tdx-collateral post` does: [`attest::post_plan`] over the accounts
    /// the program holds, sending only what is missing or newer. Returns the items sent.
    fn post_all(&mut self, quote: &[u8], c: &CollateralV3, root: &[u8; 64]) -> usize {
        // The collateral is the quote's (`tdx-collateral post --quote` checks the same).
        attest::collateral_is_for(quote, c, root).unwrap();
        let items = self.plan(c, root).0;
        let n = items.len();
        for it in &items {
            self.send_item(it).unwrap_or_else(|e| panic!("{}: {e}", it.label));
        }
        n
    }

    fn plan(&self, c: &CollateralV3, root: &[u8; 64]) -> attest::PostPlan {
        let (svm, program) = (&self.svm, self.program);
        let held = |a: &Address| svm.get_account(a).filter(|x| x.owner == program && x.lamports > 0).map(|x| x.data);
        attest::post_plan(&self.program, &self.owner.pubkey(), c, root, self.now(), held).unwrap()
    }

    /// One collateral item as `tdx-collateral post` sends it: one transaction, or a buffer's
    /// writes and its post sent again until the buffer is gone. Returns (transactions, CU).
    fn send_item(&mut self, it: &attest::Item) -> Result<(usize, u64), String> {
        match &it.tx {
            attest::Tx::One(ixs) => self.send(it.label, ixs).map(|cu| (1, cu)).map_err(|(_, e)| e),
            attest::Tx::Buffered { buffer, writes, post } => {
                let (mut n, mut cu) = (0, 0);
                for w in writes {
                    cu += self.send(&format!("{} (write)", it.label), w).map_err(|(_, e)| e)?;
                    n += 1;
                }
                let mut posts = 0;
                while self.svm.get_account(buffer).is_some_and(|a| a.lamports > 0) {
                    posts += 1;
                    assert!(posts <= attest::MAX_BUFFERED_POSTS, "buffer still open");
                    cu += self.send(&format!("{} (verify {posts})", it.label), post).map_err(|(_, e)| e)?;
                    n += 1;
                }
                self.rows.push((format!("{} total ({n} txs)", it.label), cu, 0));
                Ok((n, cu))
            }
        }
    }

    fn print(&self) {
        for (l, cu, b) in &self.rows {
            println!("{l:<34} {cu:>9} CU {b:>5} B");
        }
    }
}

/// The `sol_log_data` lines of `logs`, decoded.
fn base64_log(logs: &str) -> Vec<String> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    logs.lines()
        .filter_map(|l| l.strip_prefix("Program data: "))
        .map(|l| {
            l.split(' ')
                .map(|part| {
                    let mut out = Vec::new();
                    let (mut acc, mut bits) = (0u32, 0);
                    for c in part.bytes().filter(|c| *c != b'=') {
                        acc = (acc << 6) | A.iter().position(|a| *a == c).unwrap_or(0) as u32;
                        bits += 6;
                        if bits >= 8 {
                            bits -= 8;
                            out.push((acc >> bits) as u8);
                        }
                    }
                    String::from_utf8_lossy(&out).into_owned()
                })
                .collect::<Vec<_>>()
                .join("|")
        })
        .collect()
}

/// `r` is the program's attestation refusal (`Custom(30)`) for the reason `why`
/// (`pqtlsn_attest::Error`'s text, which the program logs).
#[track_caller]
fn assert_refused(r: Result<u64, (u64, String)>, why: &str) {
    let (_, logs) = r.expect_err(why);
    assert!(logs.contains("Custom(30)"), "expected the attestation refusal for {why:?}: {logs}");
    let said = base64_log(&logs);
    assert!(said.iter().any(|l| l == &format!("attestation refused|{why}")), "expected {why:?}, the program said {said:?}");
}

/// `r` failed because the signer may not do this (`MissingRequiredSignature`).
#[track_caller]
fn assert_not_the_owners(r: Result<u64, (u64, String)>) {
    let (_, logs) = r.expect_err("a stranger");
    assert!(logs.contains("MissingRequiredSignature"), "{logs}");
}

#[test]
fn real_intel_quote_checks_on_chain_up_to_its_binding() {
    // 2025-06-20T00:00:00Z: the collateral was issued on 2025-06-19 (10:00 to 10:32 UTC).
    let mut w = W::new(so("SOL_PQTLSN_SO", "pqtlsn_sol_program.so"), 1_750_377_600);
    let c = CollateralV3::from_json(REAL_COLLATERAL).unwrap();
    w.post_all(REAL_QUOTE, &c, &INTEL_ROOT);
    let link = [1; 32];
    let seat = w.seat(&[7; 40], &link);
    let owner = w.owner.pubkey();
    // A slot the cluster lists: the program finds its hash, builds the binding the seat's quote
    // would have, and runs the whole check. Phala's REPORTDATA is not that binding.
    let ixs = attest::register(&w.program, &owner, &seat, REAL_QUOTE, &link, b"seat.example:47910", NEWEST_SLOT, &INTEL_ROOT).unwrap();
    let bytes = wincode::serialize(&v1_transaction(&ixs, &[&w.owner], w.svm.latest_blockhash()).unwrap()).unwrap().len();
    let r = w.send("RegisterAttestedSeat (real quote)", &ixs);
    w.print();
    let cu = r.as_ref().err().map_or(0, |e| e.0);
    println!("MEASURE RegisterAttestedSeat, real Intel quote, production build: refused at the binding (the last check) after {cu} CU, 1 transaction of {bytes} B");
    // The refusal is the binding, the last check: every signature, the chain, the CRLs and the
    // TCB levels of a real Intel quote passed on-chain.
    assert_refused(r, "REPORTDATA is not the seat's binding");
    assert!(cu > 0);
    // A slot the cluster does not list is refused before anything is verified.
    let ixs = attest::register(&w.program, &owner, &seat, REAL_QUOTE, &link, b"", OLDEST_SLOT - 1, &INTEL_ROOT).unwrap();
    assert_refused(w.send("Register (real quote, an unlisted slot)", &ixs), "the quote's slot hash is not a recent slot's");
    // Collateral cannot be replaced by the same (not newer) document.
    let again = attest::post_collateral(&w.program, &owner, REAL_QUOTE, &c, &INTEL_ROOT).unwrap();
    assert_refused(w.send("PostTdxTcbInfo again", &again[4]), "collateral");
    // On 2025-07-01, inside Intel's 30 days, the same collateral is too old to register against:
    // the age is checked before the binding.
    w.set_clock(SLOT, 1_751_328_000);
    let ixs = attest::register(&w.program, &owner, &seat, REAL_QUOTE, &link, b"", NEWEST_SLOT, &INTEL_ROOT).unwrap();
    assert_refused(w.send("Register (real quote, collateral 11 days old)", &ixs), "collateral older than the accepted age");
}

/// The one program id the test-root build serves attested seats at.
fn test_root_program() -> Address {
    Address::from_str_const(pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM)
}

fn test_root_so() -> PathBuf {
    so("SOL_PQTLSN_ATTEST_SO", "pqtlsn_sol_program_attest_test.so")
}

/// The test-root build at its id, a day after the default collateral's issue.
fn test_world() -> (W, test_pki::Spec) {
    let spec = test_pki::Spec::default();
    (W::at(test_root_so(), spec.issued + DAY, test_root_program()), spec)
}

fn svn(a: u8, b: u8, c: u8) -> [u8; 16] {
    let mut s = [0u8; 16];
    s[..3].copy_from_slice(&[a, b, c]);
    s
}

/// A test-root build deployed at an id it was not built for (as if at a production id) refuses
/// every attested-seat instruction, the first collateral post included.
#[test]
fn test_pki_build_refuses_another_id() {
    let spec = test_pki::Spec::default();
    let mut w = W::at(test_root_so(), spec.issued + DAY, Address::new_from_array([0x9d; 32]));
    let (quote, c) = test_pki::make(&spec);
    let (_, ca, _) = test_pki::certs(&quote, &c);
    let ix = attest::post_ca(&w.program, &w.owner.pubkey(), &ca, &TEST_ROOT).unwrap();
    assert_refused(w.send("PostTdxCa at a foreign id", &ix), "a test-root build at a program id it was not built for");
}

/// The accept path, and what it leaves on chain: the record holds what the checker returned
/// (the same checker, run here off-chain on the same quote and collateral), and a consumer's
/// read of it counts for two days and not a second longer.
#[test]
fn test_pki_seat_registers_and_a_consumer_reads_it() {
    let (mut w, spec) = test_world();
    let (pk, link) = ([7u8; 40], [0x1c; 32]);
    // A platform Intel lists advisories for, on an instance the host named.
    let spec = test_pki::Spec {
        status: "SWHardeningNeeded",
        level_advisories: vec!["INTEL-SA-01312", "INTEL-SA-00042"],
        qe_advisories: vec!["INTEL-SA-01312"],
        mrowner: [0x77; 48],
        ..spec
    };
    let (quote, c) = w.quote(&pk, &link, NEWEST_SLOT, &spec);
    let posted = w.post_all(&quote, &c, &TEST_ROOT);
    let collateral_txs = w.rows.len();
    let collateral_cu: u64 = w.rows.iter().map(|r| r.1).sum();
    let seat = w.seat(&pk, &link);
    let owner = w.owner.pubkey();
    let ixs = w.register(&owner, &seat, &quote, &link, b"seat.example:47910", NEWEST_SLOT);
    let cu = w.send("RegisterAttestedSeat", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.print();
    let bytes = w.rows.last().unwrap().2;
    println!("MEASURE RegisterAttestedSeat, test-PKI quote, test-root build: {cu} CU, 1 transaction of {bytes} B");
    println!("MEASURE test-PKI collateral, test-root build: {posted} items, {collateral_txs} transactions, {collateral_cu} CU");
    let now = w.now();
    let s = w.svm.get_account(&seat).unwrap();
    let a = w.attestation(&seat);
    assert!(wa::attested_seat(&seat.to_bytes(), &s.data, &a, SLOT, now, &wa::INTEL_ROOT).is_none(), "a test-root record is never Intel's");
    assert_eq!(a[at::ROOT..at::ROOT + 32], wa::TEST_ROOT);
    let got = wa::attested_seat(&seat.to_bytes(), &s.data, &a, SLOT, now, &wa::TEST_ROOT).expect("attested");

    // What the checker returns for this quote against this collateral, off-chain.
    let rd = w.report_data(&pk, &link, &slot_hash(NEWEST_SLOT));
    let want = pqtlsn_attest::host::check_quote_under(&quote, &c, now, &rd, &TEST_ROOT).unwrap();
    let q = pqtlsn_attest::quote::Quote::parse(&quote).unwrap();
    assert_eq!(want.measurement, binding::measurement(&HostSha, &q));
    assert_eq!((got.platform, got.evidence, got.algorithm), (wa::PLATFORM_TDX, 1, 1));
    assert_eq!((got.evidence, got.algorithm), (want.evidence, want.algorithm));
    assert_eq!((got.measurement_version, *got.measurement), (2, want.measurement));
    assert_eq!(got.measurement_version, binding::MEASUREMENT_VERSION);
    assert_eq!((got.status, want.status), (pqtlsn_attest::STATUS_SW_HARDENING_NEEDED, pqtlsn_attest::STATUS_SW_HARDENING_NEEDED));
    assert_eq!((got.tcb_date, got.tcb_eval), (want.tcb_date, want.tcb_eval));
    assert_eq!(got.tcb_eval, 17);
    assert_eq!(got.advisory_ids().collect::<Vec<_>>(), want.advisories.ids());
    assert_eq!((got.advisory_ids().collect::<Vec<_>>(), got.advisories_incomplete), (vec![1312, 42], false));
    assert_eq!((got.collateral_issued, want.collateral_issued), (spec.issued, spec.issued));
    assert_eq!((*got.fmspc, *got.ppid_hash), (want.fmspc, want.ppid_hash));
    assert_eq!((*got.fmspc, *got.ppid_hash), (test_pki::FMSPC, pqtlsn_attest::Sha256::hashv(&HostSha, &[&[9u8; 16]])));
    assert_eq!((got.pck_ca, got.sgx_type, got.platform_flags), (want.pck_ca, want.sgx_type, want.platform_flags));
    assert_eq!((*got.mrowner, want.mrowner), ([0x77; 48], [0x77; 48]));
    assert_eq!(a[at::QUOTE_DIGEST..at::QUOTE_DIGEST + 32], want.quote_digest);
    assert_eq!(*got.link_key_hash, link);
    assert_eq!(a[at::PK..at::PK + 40], pk);
    assert_eq!(&a[at::ENDPOINT..at::ENDPOINT + 18], b"seat.example:47910");
    assert!(a[at::ENDPOINT + 18..at::ENDPOINT + 64].iter().chain(&a[at::RESERVED..]).all(|&b| b == 0));
    // When: this slot and time, the slot the quote bound, and two days of validity.
    assert_eq!((got.slot, got.unix, got.quote_slot), (SLOT, now, NEWEST_SLOT));
    assert_eq!(got.valid_until, now + pqtlsn_attest::ATTESTATION_PERIOD_S);
    assert_eq!(pqtlsn_attest::ATTESTATION_PERIOD_S, 2 * DAY);

    // Expiry: it counts from the registration for two days, and not one second more.
    let at_time = |t: i64| wa::attested_seat(&seat.to_bytes(), &s.data, &a, SLOT, t, &wa::TEST_ROOT).is_some();
    assert!(at_time(now));
    assert!(at_time(now + 2 * DAY), "the last second");
    assert!(!at_time(now + 2 * DAY + 1), "two days and one second later");
    assert!(!at_time(now - 1));
}

#[test]
fn test_pki_refusals_on_chain() {
    let (mut w, spec) = test_world();
    let (pk, link) = ([8u8; 40], [0x2d; 32]);
    let (quote, c) = w.quote(&pk, &link, NEWEST_SLOT, &spec);
    w.post_all(&quote, &c, &TEST_ROOT);
    let seat = w.seat(&pk, &link);
    let owner = w.owner.pubkey();
    // Another link key than the quote bound and the seat names.
    let ixs = w.register(&owner, &seat, &quote, &[0; 32], b"", NEWEST_SLOT);
    assert_refused(w.send("Register (other link key)", &ixs), "the link key is not the seat account's");
    // A quote that binds another link key than the seat account names, registered as it binds:
    // any TD can quote a seat's Jorts key beside a link key of its own.
    let other_link = [0x2e; 32];
    let (other, _) = w.quote(&pk, &other_link, NEWEST_SLOT, &spec);
    let ixs = w.register(&owner, &seat, &other, &other_link, b"", NEWEST_SLOT);
    assert_refused(w.send("Register (a quote for another link key)", &ixs), "the link key is not the seat account's");
    // And registered under the seat's link key, it is not the seat's binding.
    let ixs = w.register(&owner, &seat, &other, &link, b"", NEWEST_SLOT);
    assert_refused(w.send("Register (a quote for another link key, as the seat's)", &ixs), "REPORTDATA is not the seat's binding");
    // Without its precompile instruction: no signature counts.
    let ixs = w.register(&owner, &seat, &quote, &link, b"", NEWEST_SLOT);
    let (_, logs) = w.send("Register (no precompile)", &ixs[1..]).expect_err("no precompile");
    assert!(logs.contains("Custom(30)"), "{logs}");
    // A quote bound to this seat's key from a debug TD.
    let (dbg, _) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { td_attributes: [1, 0, 0, 0x10, 0, 0, 0, 0], ..spec.clone() });
    let ixs = w.register(&owner, &seat, &dbg, &link, b"", NEWEST_SLOT);
    assert_refused(w.send("Register (debug TD)", &ixs), "debug TD");
    // An evidence format the program does not know (2): refused, whatever follows the byte.
    let mut ixs = w.register(&owner, &seat, &quote, &link, b"", NEWEST_SLOT);
    assert_eq!(ixs[1].data[1 + wa::register::FORMAT], pqtlsn_attest::EVIDENCE_TDX_ECDSA_P256);
    ixs[1].data[1 + wa::register::FORMAT] = 2;
    assert_refused(w.send("Register (evidence format 2)", &ixs), "evidence format");
    // Not the seat's owner, and nothing registered yet: a stranger cannot create the record.
    let stranger = w.stranger();
    let ixs = w.register(&stranger.pubkey(), &seat, &quote, &link, b"", NEWEST_SLOT);
    assert_not_the_owners(w.send_as("Register (a stranger, no record yet)", &ixs, &stranger));
    assert!(w.attestation(&seat).is_empty(), "nothing was registered");
    w.print();
}

/// Freshness: the quote must bind the hash the `SlotHashes` sysvar holds for the slot the
/// registration names.
#[test]
fn test_pki_quote_must_bind_a_recent_slot_hash() {
    let (mut w, spec) = test_world();
    let (pk, link) = ([0x51u8; 40], [0x52; 32]);
    let (quote, c) = w.quote(&pk, &link, NEWEST_SLOT, &spec);
    w.post_all(&quote, &c, &TEST_ROOT);
    let seat = w.seat(&pk, &link);
    let owner = w.owner.pubkey();
    // The wrong hash for the slot: a quote that binds a hash the cluster never had (a quote made
    // before the slot existed can only guess), and one that binds another listed slot's hash.
    let (guessed, _) = test_pki::make(&test_pki::Spec { report_data: w.report_data(&pk, &link, &[0xee; 32]), ..spec.clone() });
    let ixs = w.register(&owner, &seat, &guessed, &link, b"", NEWEST_SLOT);
    assert_refused(w.send("Register (a hash no slot has)", &ixs), "REPORTDATA is not the seat's binding");
    let ixs = w.register(&owner, &seat, &quote, &link, b"", NEWEST_SLOT - 1);
    assert_refused(w.send("Register (another slot's hash)", &ixs), "REPORTDATA is not the seat's binding");
    // A slot the sysvar does not list: older than its window, the current slot, a later one. The
    // quote binds exactly what this test's sysvar would hold for that slot if it listed it.
    for slot in [OLDEST_SLOT - 1, 3, SLOT, SLOT + 7] {
        let (old, _) = w.quote(&pk, &link, slot, &spec);
        let ixs = w.register(&owner, &seat, &old, &link, b"", slot);
        assert_refused(w.send(&format!("Register (slot {slot}, not listed)"), &ixs), "the quote's slot hash is not a recent slot's");
    }
    // Another account in the sysvar's place, holding the hash the quote binds.
    let mut ixs = w.register(&owner, &seat, &quote, &link, b"", NEWEST_SLOT);
    let fake = Address::new_from_array([0xfa; 32]);
    let real = w.svm.get_account(&Address::new_from_array(wa::SLOT_HASHES)).unwrap();
    w.svm.set_account(fake, solana_account::Account { owner: Address::new_from_array([0xfb; 32]), ..real }).unwrap();
    let at_sysvar = ixs[1].accounts.iter().position(|m| m.pubkey == Address::new_from_array(wa::SLOT_HASHES)).expect("the sysvar is an account");
    ixs[1].accounts[at_sysvar].pubkey = fake;
    let (_, logs) = w.send("Register (not the sysvar)", &ixs).expect_err("another account as SlotHashes");
    assert!(logs.contains("InvalidInstructionData"), "{logs}");
    assert!(w.attestation(&seat).is_empty());
    // The oldest listed slot still counts, and the record names it.
    let (oldest, _) = w.quote(&pk, &link, OLDEST_SLOT, &spec);
    let ixs = w.register(&owner, &seat, &oldest, &link, b"", OLDEST_SLOT);
    w.send("Register (the oldest listed slot)", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    let a = w.attestation(&seat);
    assert_eq!(u64::from_le_bytes(a[at::QUOTE_SLOT..at::QUOTE_SLOT + 8].try_into().unwrap()), OLDEST_SLOT);
    w.print();
}

/// Review A3: collateral taken under a TCB Signing certificate that the root CRL has since revoked
/// stops counting, and stops blocking its replacement.
#[test]
fn test_pki_a_revoked_tcb_signer_ends_its_collateral() {
    let (mut w, spec) = test_world();
    let (pk, link) = ([0x61u8; 40], [0x62; 32]);
    let (quote, c) = w.quote(&pk, &link, NEWEST_SLOT, &spec);
    assert_eq!(w.post_all(&quote, &c, &TEST_ROOT), 6);
    let seat = w.seat(&pk, &link);
    let owner = w.owner.pubkey();
    let register = |w: &W| w.register(&owner, &seat, &quote, &link, b"", NEWEST_SLOT);
    w.send("Register (before the revocation)", &register(&w)).unwrap_or_else(|(_, e)| panic!("{e}"));

    // A second TCB Signing certificate (another key, serial 9), and under it a TCB info and a QE
    // identity with a LOWER evaluation number, issued an hour later.
    let second = test_pki::Spec { tcb_key: 0x77, tcb_serial: 9, eval: spec.eval - 1, issued: spec.issued + 3_600, ..spec.clone() };
    let (quote2, c2) = w.quote(&pk, &link, NEWEST_SLOT, &second);
    // A root CRL, later than the held one, that revokes serial 3: the first TCB Signing certificate.
    let (_, revoking) = test_pki::make(&test_pki::Spec { root_revokes: vec![3], issued: spec.issued + 7_200, ..spec.clone() });
    let (_, _, signer2) = test_pki::certs(&quote2, &c2);
    let signer2_key = pqtlsn_attest::x509::Cert::parse(&signer2).unwrap().key;
    let signer2_acct = attest::ca_address(&w.program, &signer2_key);
    w.send("PostTdxCa (second TCB Signing)", &attest::post_ca(&w.program, &owner, &signer2, &TEST_ROOT).unwrap())
        .unwrap_or_else(|(_, e)| panic!("{e}"));
    let fmspc = test_pki::FMSPC;
    let tcb2 = attest::post_json(&w.program, &owner, Some(&fmspc), c2.tcb_info.as_bytes(), &c2.tcb_info_signature, &signer2_acct, &signer2_key);
    let qe2 = attest::post_json(&w.program, &owner, None, c2.qe_identity.as_bytes(), &c2.qe_identity_signature, &signer2_acct, &signer2_key);
    let tcb_held = attest::tcb_address(&w.program, &fmspc);
    let held_eval = |w: &W| pqtlsn_attest::collateral::TcbInfo::new(&w.svm.get_account(&tcb_held).unwrap().data[wa::tcb::BODY..]).unwrap().eval();

    // Before the revocation: a lower evaluation number does not replace the held document.
    assert_refused(w.send("PostTdxTcbInfo (lower number, held signer good)", &tcb2), "collateral");
    assert_refused(w.send("PostTdxQeIdentity (lower number, held signer good)", &qe2), "collateral");
    assert_eq!(held_eval(&w), spec.eval);
    // The plan agrees: of the second collateral only its CRLs (an hour newer) are to be posted.
    let (send, _) = w.plan(&c2, &TEST_ROOT);
    assert_eq!(send.iter().map(|i| i.label).collect::<Vec<_>>(), ["PostTdxCrl (root)", "PostTdxCrl (PCK CA)"]);

    // The revocation lands (the CRL is strictly newer than the held one).
    w.send("PostTdxCrl (root, revoking TCB Signing)", &attest::post_crl(&w.program, &owner, &revoking.root_ca_crl, None, &TEST_ROOT).unwrap())
        .unwrap_or_else(|(_, e)| panic!("{e}"));
    // Registration against the unchanged held TCB info and QE identity is now refused.
    assert_refused(w.send("Register (held collateral's signer revoked)", &register(&w)), "revoked");
    // Nothing more can be posted under the revoked certificate.
    let signer1_key = pqtlsn_attest::x509::Cert::parse(&test_pki::certs(&quote, &c).2).unwrap().key;
    let (_, newer) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { issued: spec.issued + 7_200, ..spec.clone() });
    let under_revoked = attest::post_json(
        &w.program,
        &owner,
        Some(&fmspc),
        newer.tcb_info.as_bytes(),
        &newer.tcb_info_signature,
        &attest::ca_address(&w.program, &signer1_key),
        &signer1_key,
    );
    assert_refused(w.send("PostTdxTcbInfo (newer, under the revoked signer)", &under_revoked), "revoked");

    // The plan now posts the second signer's documents, lower number and all (and not its root
    // CRL, older than the held one); and the program, which refused them as stale a moment ago,
    // takes them.
    let (send, _) = w.plan(&c2, &TEST_ROOT);
    assert_eq!(send.iter().map(|i| i.label).collect::<Vec<_>>(), ["PostTdxCrl (PCK CA)", "PostTdxTcbInfo", "PostTdxQeIdentity"]);
    w.send("PostTdxTcbInfo (lower number, held signer revoked)", &tcb2).unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(held_eval(&w), spec.eval - 1, "the held TCB info was replaced");
    let held = w.svm.get_account(&tcb_held).unwrap().data;
    let signer = pqtlsn_attest::collateral::Ca::new(&held[wa::tcb::SIGNER..wa::tcb::BODY]).unwrap();
    assert_eq!(signer.key(), signer2_key, "the record beside it names the signer it was verified under");
    // The QE identity is still the revoked signer's: no registration yet.
    assert_refused(w.send("Register (QE identity's signer revoked)", &register(&w)), "revoked");
    w.send("PostTdxQeIdentity (lower number, held signer revoked)", &qe2).unwrap_or_else(|(_, e)| panic!("{e}"));
    // With both replaced the seat registers again, and its record carries the lower number.
    w.send("Register (after the replacement)", &register(&w)).unwrap_or_else(|(_, e)| panic!("{e}"));
    let a = w.attestation(&seat);
    assert_eq!(u32::from_le_bytes(a[at::TCB_EVAL..at::TCB_EVAL + 4].try_into().unwrap()), spec.eval - 1);
    // The exception ended with the revoked signer: the good one's documents are held to the order again.
    assert_refused(w.send("PostTdxTcbInfo (the same again)", &tcb2), "collateral");
    w.print();
}

/// Review A5: a TD 1.5 quote (version 5) carries the TD's current TCB (`TEE_TCB_SVN2`) beside its
/// launch TCB, and the program appraises it: a TD launched on the top level whose current TCB
/// matches the OutOfDate level is refused.
#[test]
fn test_pki_td15_current_tcb_is_appraised_on_chain() {
    let (mut w, spec) = test_world();
    let (pk, link) = ([0x71u8; 40], [0x72; 32]);
    // The TCB info's top level asks TDX component 2 to be 2; module TDX_01 is OutOfDate at ISVSVN 2.
    let spec = test_pki::Spec { level_tdx: svn(0, 0, 2), modules: vec![(1, vec![(4, "UpToDate"), (2, "OutOfDate")])], ..spec };
    let (good, c) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { tee_tcb_svn2: Some(svn(4, 1, 2)), ..spec.clone() });
    w.post_all(&good, &c, &TEST_ROOT);
    let seat = w.seat(&pk, &link);
    let owner = w.owner.pubkey();
    // Launched on the top level, now below it: a platform component, then the module's ISVSVN.
    for now in [svn(4, 1, 1), svn(3, 1, 2)] {
        let (q, _) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { tee_tcb_svn2: Some(now), ..spec.clone() });
        assert_eq!(u16::from_le_bytes([q[0], q[1]]), 5, "a version 5 quote");
        let ixs = w.register(&owner, &seat, &q, &link, b"", NEWEST_SLOT);
        assert_refused(w.send("Register (TD 1.5, current TCB out of date)", &ixs), "the TD's current TCB (TEE_TCB_SVN2) is worse than accepted");
    }
    // Launched below it and updated since: Intel's "relaunch advised", refused too.
    let (q, _) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { tee_tcb_svn: svn(4, 1, 1), tee_tcb_svn2: Some(svn(4, 1, 2)), ..spec.clone() });
    let ixs = w.register(&owner, &seat, &q, &link, b"", NEWEST_SLOT);
    assert_refused(w.send("Register (TD 1.5, launched out of date)", &ixs), "the TD was launched on an out-of-date TCB: relaunch it");
    assert!(w.attestation(&seat).is_empty());
    // Launched and running on the top level: the same TD 1.5 quote format registers.
    let ixs = w.register(&owner, &seat, &good, &link, b"", NEWEST_SLOT);
    let cu = w.send("Register (TD 1.5, current TCB up to date)", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.print();
    println!(
        "MEASURE RegisterAttestedSeat, test-PKI TD 1.5 (version 5) quote, test-root build: {cu} CU, 1 transaction of {} B",
        w.rows.last().unwrap().2
    );
    assert_eq!(w.attestation(&seat)[at::STATUS], pqtlsn_attest::STATUS_UP_TO_DATE);
}

/// Collateral more than seven days old is refused at registration, though Intel's own bound
/// (its nextUpdate, 30 days after issue) has not passed.
#[test]
fn test_pki_collateral_older_than_seven_days_is_refused() {
    let (mut w, spec) = test_world();
    let (pk, link) = ([0x81u8; 40], [0x82; 32]);
    let (quote, c) = w.quote(&pk, &link, NEWEST_SLOT, &spec);
    w.post_all(&quote, &c, &TEST_ROOT);
    let seat = w.seat(&pk, &link);
    let owner = w.owner.pubkey();
    let ixs = w.register(&owner, &seat, &quote, &link, b"", NEWEST_SLOT);
    assert_eq!(pqtlsn_attest::MAX_COLLATERAL_AGE_S, 7 * DAY);
    // Seven days and one second after issue.
    w.set_clock(SLOT, spec.issued + 7 * DAY + 1);
    assert_refused(w.send("Register (collateral 7 d + 1 s old)", &ixs), "collateral older than the accepted age");
    assert!(w.attestation(&seat).is_empty());
    // It is unexpired: the same collateral can still be checked as Intel bounds it.
    let held = w.svm.get_account(&attest::tcb_address(&w.program, &test_pki::FMSPC)).unwrap().data;
    let tcb = pqtlsn_attest::collateral::TcbInfo::new(&held[wa::tcb::BODY..]).unwrap();
    assert!(tcb.next_update() > w.now() + 20 * DAY, "23 days of Intel's validity left");
    // At seven days exactly it still registers.
    w.set_clock(SLOT, spec.issued + 7 * DAY);
    w.send("Register (collateral 7 d old)", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    // And a renewal a second later is refused like a first registration.
    w.set_clock(SLOT, spec.issued + 7 * DAY + 1);
    assert_refused(w.send("Renew (collateral 7 d + 1 s old)", &ixs), "collateral older than the accepted age");
    w.print();
}

/// Renewal: anyone may send fresh evidence of the same TD for a seat that is registered; what the
/// record says about the seat changes only by its owner's hand.
#[test]
fn test_pki_anyone_renews_and_only_the_owner_changes_the_record() {
    let (mut w, spec) = test_world();
    let (pk, link) = ([0x91u8; 40], [0x92; 32]);
    let endpoint = b"seat.example:47910";
    let (quote, c) = w.quote(&pk, &link, NEWEST_SLOT - 5, &spec);
    w.post_all(&quote, &c, &TEST_ROOT);
    let seat = w.seat(&pk, &link);
    let owner = w.owner.pubkey();
    let first_time = w.now();
    let ixs = w.register(&owner, &seat, &quote, &link, endpoint, NEWEST_SLOT - 5);
    w.send("Register (the owner)", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    let first = w.attestation(&seat);
    let i64_at = |d: &[u8], o: usize| i64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    let u64_at = |d: &[u8], o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    assert_eq!((i64_at(&first, at::UNIX), u64_at(&first, at::QUOTE_SLOT), u64_at(&first, at::SLOT)), (first_time, NEWEST_SLOT - 5, SLOT));

    // A day later a stranger sends a fresh quote of the same TD, bound to a newer slot's hash.
    let stranger = w.stranger();
    let payer = stranger.pubkey();
    w.set_clock(SLOT + 1, first_time + DAY);
    let (fresh, _) = w.quote(&pk, &link, NEWEST_SLOT, &spec);
    let ixs = w.register(&payer, &seat, &fresh, &link, endpoint, NEWEST_SLOT);
    let cu = w.send_as("Renew (a stranger, fresh quote)", &ixs, &stranger).unwrap_or_else(|(_, e)| panic!("{e}"));
    println!("MEASURE renewal by a stranger, test-PKI quote, test-root build: {cu} CU, 1 transaction of {} B", w.rows.last().unwrap().2);
    let renewed = w.attestation(&seat);
    assert_eq!(i64_at(&renewed, at::UNIX), first_time + DAY);
    assert_eq!(i64_at(&renewed, at::VALID_UNTIL), first_time + DAY + pqtlsn_attest::ATTESTATION_PERIOD_S);
    assert_eq!((u64_at(&renewed, at::QUOTE_SLOT), u64_at(&renewed, at::SLOT)), (NEWEST_SLOT, SLOT + 1));
    assert_ne!(renewed[at::QUOTE_DIGEST..at::QUOTE_DIGEST + 32], first[at::QUOTE_DIGEST..at::QUOTE_DIGEST + 32], "another quote");
    // Everything a renewal may not choose is as it was.
    // (between them: slot, time, valid until, quote slot, collateral issue date, quote digest).
    assert_eq!(renewed[..at::SLOT], first[..at::SLOT]);
    assert_eq!(renewed[at::FMSPC..], first[at::FMSPC..]);
    // A consumer reads it past the first registration's two days.
    let s = w.svm.get_account(&seat).unwrap().data;
    let read_at = first_time + 2 * DAY + 1;
    assert!(wa::attested_seat(&seat.to_bytes(), &s, &first, SLOT, read_at, &wa::TEST_ROOT).is_none());
    assert!(wa::attested_seat(&seat.to_bytes(), &s, &renewed, SLOT, read_at, &wa::TEST_ROOT).is_some());

    // The stranger's quote from another TD (another MRTD: another measurement) binding the same
    // key: any TD can quote a seat's public key, and this must not replace the record.
    let other_td = test_pki::Spec { mrtd: [0xbd; 48], ..spec.clone() };
    let (other, _) = w.quote(&pk, &link, NEWEST_SLOT, &other_td);
    let by_stranger = w.register(&payer, &seat, &other, &link, endpoint, NEWEST_SLOT);
    assert_not_the_owners(w.send_as("Register (a stranger, another measurement)", &by_stranger, &stranger));
    // Nor a quote of the same TD on another instance (MROWNER), nor another endpoint.
    let (moved_td, _) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { mrowner: [5; 48], ..spec.clone() });
    let ixs = w.register(&payer, &seat, &moved_td, &link, endpoint, NEWEST_SLOT);
    assert_not_the_owners(w.send_as("Register (a stranger, another MROWNER)", &ixs, &stranger));
    let ixs = w.register(&payer, &seat, &fresh, &link, b"elsewhere.example:1", NEWEST_SLOT);
    assert_not_the_owners(w.send_as("Register (a stranger, another endpoint)", &ixs, &stranger));
    assert_eq!(w.attestation(&seat), renewed, "the record is as the renewal left it");
    // A stranger's renewal is checked like any registration: a debug TD's quote is refused.
    let (dbg, _) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { td_attributes: [1, 0, 0, 0x10, 0, 0, 0, 0], ..spec.clone() });
    let ixs = w.register(&payer, &seat, &dbg, &link, endpoint, NEWEST_SLOT);
    assert_refused(w.send_as("Renew (a stranger, debug TD)", &ixs, &stranger), "debug TD");

    // The owner may register the other TD's quote: the record then says the other measurement.
    let by_owner = w.register(&owner, &seat, &other, &link, endpoint, NEWEST_SLOT);
    w.send("Register (the owner, another measurement)", &by_owner).unwrap_or_else(|(_, e)| panic!("{e}"));
    let changed = w.attestation(&seat);
    let q = pqtlsn_attest::quote::Quote::parse(&other).unwrap();
    assert_eq!(changed[at::MEASUREMENT..at::MEASUREMENT + 32], binding::measurement(&HostSha, &q));
    assert_ne!(changed[at::MEASUREMENT..at::MEASUREMENT + 32], renewed[at::MEASUREMENT..at::MEASUREMENT + 32]);
    w.print();
}

/// `tdx-collateral post` twice: the second finds everything held and sends nothing; a newer TCB
/// info and QE identity (issued an hour later) are the only items it sends then. And
/// `register-attested-seat --create`: CreateSeat, the precompile and RegisterAttestedSeat in one
/// v1 transaction.
#[test]
fn test_pki_post_plan_and_one_transaction_registration() {
    let (mut w, spec) = test_world();
    let (pk, link) = ([9u8; 40], [0x3e; 32]);
    let (quote, c) = w.quote(&pk, &link, NEWEST_SLOT, &spec);
    assert_eq!(w.post_all(&quote, &c, &TEST_ROOT), 6);
    assert_eq!(w.post_all(&quote, &c, &TEST_ROOT), 0, "all held: nothing to send");
    // Collateral issued an hour later (same keys, a new CRL and documents): the CRLs, TCB info and
    // QE identity are newer, the CAs held already.
    let (_, later) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { issued: spec.issued + 3_600, ..spec.clone() });
    w.set_clock(SLOT, spec.issued + DAY + 3_600);
    assert_eq!(w.post_all(&quote, &later, &TEST_ROOT), 4);
    let owner = w.owner.pubkey();
    let create = attest::SeatArg::Create { genesis: GENESIS, pk, expiry: 1_000_000 };
    let (seat, ixs) = attest::register_seat(&w.program, &owner, &create, &quote, &link, b"seat.example:47910", NEWEST_SLOT, &TEST_ROOT).unwrap();
    assert_eq!(ixs.len(), 3);
    assert_eq!(seat, Ix::new(w.program).pdas.seat(&owner, &GENESIS, &pk, 1_000_000, &link), "the address a seat derives for itself");
    let cu = w.send("CreateSeat+RegisterAttestedSeat", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.print();
    println!("MEASURE CreateSeat+RegisterAttestedSeat, test-PKI quote, test-root build: {cu} CU, 1 transaction of {} B", w.rows.last().unwrap().2);
    let s = w.svm.get_account(&seat).unwrap();
    assert_eq!(pqtlsn_sol_wire::account::seat::link_key(&s.data), Some(link), "the seat names the link key the quote bound");
    let a = w.attestation(&seat);
    assert!(wa::attested_seat(&seat.to_bytes(), &s.data, &a, SLOT, w.now(), &wa::TEST_ROOT).is_some());
    // The same transaction for Intel's real quote (Phala's, a 1,269-byte PCK leaf) fits too.
    let create = attest::SeatArg::Create { genesis: GENESIS, pk, expiry: 1_000_000 };
    let (_, ixs) = attest::register_seat(&w.program, &owner, &create, REAL_QUOTE, &link, &[b'x'; 64], NEWEST_SLOT, &INTEL_ROOT).unwrap();
    let tx = v1_transaction(&ixs, &[&w.owner], w.svm.latest_blockhash()).unwrap();
    let bytes = wincode::serialize(&tx).unwrap().len();
    println!("MEASURE CreateSeat+RegisterAttestedSeat, real Intel quote, 64-byte endpoint: 1 transaction of {bytes} B");
    assert!(bytes <= 4_096);
}

const PCS: &str = "tests/data/pcs-2026-12-10";
/// 2026-12-10T21:32:12Z, when the recorded PCS responses were fetched.
const PCS_FETCHED: i64 = 1_796_938_332;

/// Intel's responses as recorded on 2026-12-10 with no `update` parameter: the `standard`
/// evaluation set, number 20 (`tests/pcs.rs`).
fn recorded_pcs() -> CollateralV3 {
    use pqtlsn_sol_client::pcs::{self, Responses, Served};
    let f = |n: &str| std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(PCS).join(n)).unwrap();
    let served = |b: &str, c: &str| Served { body: f(b), issuer_chain: String::from_utf8(f(c)).unwrap().trim().to_string() };
    pcs::assemble(&Responses {
        tcb_info: served("tcb.json", "tcb.issuer-chain"),
        qe_identity: served("qe_identity.json", "qe_identity.issuer-chain"),
        pck_crl: served("pckcrl.der", "pckcrl.issuer-chain"),
        root_crl: f("root_crl.der"),
    })
    .unwrap()
}

/// Intel's real collateral as its PCS served it on 2026-12-10, posted on the production build at
/// that date: its 5,524-byte TCB info does not fit a transaction with the precompile, so it goes
/// through the buffer, its real Intel signature verified on chain in software over several
/// transactions. A one-byte change in the buffered document is refused.
#[test]
fn real_pcs_collateral_posts_with_the_tcb_info_buffered() {
    let c = recorded_pcs();
    // First a tampered TCB info: everything else posted, the TCB info refused at the end of its
    // verification.
    let mut w = W::new(so("SOL_PQTLSN_SO", "pqtlsn_sol_program.so"), PCS_FETCHED);
    let mut bad = recorded_pcs();
    let at = bad.tcb_info.find("\"tcbEvaluationDataNumber\":").unwrap() + 26;
    let mut b = bad.tcb_info.into_bytes();
    b[at] ^= 1;
    bad.tcb_info = String::from_utf8(b).unwrap();
    let items = attest::collateral_items(&w.program, &w.owner.pubkey(), &bad, &INTEL_ROOT).unwrap();
    assert!(matches!(items[4].tx, attest::Tx::Buffered { .. }), "the TCB info is buffered");
    for it in &items {
        println!("{:<26} {}", it.label, if matches!(it.tx, attest::Tx::One(_)) { "one transaction" } else { "buffered" });
    }
    for it in &items[..4] {
        w.send_item(it).unwrap_or_else(|e| panic!("{}: {e}", it.label));
    }
    let err = w.send_item(&items[4]).expect_err("a changed TCB info");
    assert!(err.contains("Custom(30)"), "{err}");
    w.print();

    let mut w = W::new(so("SOL_PQTLSN_SO", "pqtlsn_sol_program.so"), PCS_FETCHED);
    let items = attest::collateral_items(&w.program, &w.owner.pubkey(), &c, &INTEL_ROOT).unwrap();
    let (mut txs, mut total) = (0, 0);
    for it in &items {
        let (n, cu) = w.send_item(it).unwrap_or_else(|e| panic!("{}: {e}", it.label));
        println!("MEASURE real PCS collateral of 2026-12-10, production build: {:<26} {n:>2} transactions {cu:>9} CU", it.label);
        txs += n;
        total += cu;
    }
    w.print();
    println!(
        "MEASURE real PCS collateral of 2026-12-10, production build: all six items {txs} transactions {total} CU (TCB info {} B)",
        c.tcb_info.len()
    );
    let tcb = w.svm.get_account(&items[4].held).expect("TCB info held");
    let held = pqtlsn_attest::collateral::TcbInfo::new(&tcb.data[wa::tcb::BODY..]).unwrap();
    assert_eq!((held.fmspc(), held.eval()), ([0xb0, 0xc0, 0x6f, 0, 0, 0], 20));
    // Beside it, the record of the TCB Signing certificate it was verified under.
    let signer = pqtlsn_attest::collateral::Ca::new(&tcb.data[wa::tcb::SIGNER..wa::tcb::BODY]).unwrap();
    assert_eq!(signer.kind(), pqtlsn_attest::collateral::CA_TCB_SIGNING);
    assert_eq!(tcb.data.len(), wa::tcb::BODY + pqtlsn_attest::collateral::tcb_info::LEN);
    let qe = w.svm.get_account(&items[5].held).expect("QE identity held");
    assert_eq!(qe.data.len(), wa::qe::BODY + pqtlsn_attest::collateral::qe_identity::LEN);
    assert_eq!(qe.data[wa::qe::SIGNER..wa::qe::BODY], tcb.data[wa::tcb::SIGNER..wa::tcb::BODY]);
    // The buffer is closed, its rent back to the poster.
    let attest::Tx::Buffered { buffer, .. } = &items[4].tx else { unreachable!() };
    assert!(w.svm.get_account(buffer).is_none_or(|a| a.lamports == 0));
    // Posting it again is refused as not newer; the plan skips it.
    let (again, skipped) = w.plan(&c, &INTEL_ROOT);
    assert_eq!((again.len(), skipped.len()), (0, 6));
}

/// The test-root build: a TCB info larger than a transaction (Spec::tcb_advisories) goes through
/// the buffer, and the seat registers against it.
#[test]
fn test_pki_large_tcb_info_is_buffered_and_registers() {
    let (mut w, spec) = test_world();
    let (pk, link) = ([0x44u8; 40], [0x4f; 32]);
    let (quote, c) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { tcb_advisories: 250, ..spec });
    assert!(c.tcb_info.len() > 4_096, "{} B", c.tcb_info.len());
    let items = attest::collateral_items(&w.program, &w.owner.pubkey(), &c, &TEST_ROOT).unwrap();
    let attest::Tx::Buffered { buffer, writes, post } = &items[4].tx else { panic!("the TCB info is buffered") };
    // A buffer abandoned after its first write: a stranger cannot close it, its poster can.
    w.send("buffer write", &writes[0]).unwrap();
    let stranger = w.stranger();
    let close = [attest::buffer_close(&w.program, &stranger.pubkey(), buffer)];
    assert!(w.send_as("buffer close (a stranger)", &close, &stranger).is_err(), "a stranger closed the buffer");
    // Its post refuses an incomplete document.
    assert!(w.send("buffer post (incomplete)", post).is_err());
    let before = w.svm.get_balance(&w.owner.pubkey()).unwrap();
    w.send("buffer close", &[attest::buffer_close(&w.program, &w.owner.pubkey(), buffer)]).unwrap();
    assert!(w.svm.get_balance(&w.owner.pubkey()).unwrap() > before, "the rent came back");
    assert_eq!(w.post_all(&quote, &c, &TEST_ROOT), 6);
    let create = attest::SeatArg::Create { genesis: GENESIS, pk, expiry: 1_000_000 };
    let owner = w.owner.pubkey();
    let (seat, ixs) = attest::register_seat(&w.program, &owner, &create, &quote, &link, b"seat.example:47910", NEWEST_SLOT, &TEST_ROOT).unwrap();
    w.send("CreateSeat+RegisterAttestedSeat", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.print();
    let s = w.svm.get_account(&seat).unwrap();
    let a = w.attestation(&seat);
    assert!(wa::attested_seat(&seat.to_bytes(), &s.data, &a, SLOT, w.now(), &wa::TEST_ROOT).is_some());
}
