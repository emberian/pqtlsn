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
//! * The tests of answers (requests, releases, the example consumer: `SOL_PQTLSN_CONSUMER_SO`,
//!   default `target/deploy/pqtlsn_sol_consumer_attest_test.so`, built with
//!   `SOL_PQTLSN_BASE_PROGRAM` the test-root program id) fund their requests in the mint the
//!   test-root build pins ([`test_mint`]: devnet's, as `.github/workflows/ci.yml` builds it) and
//!   pay the builders' share to mainnet's builders' wallet, which it keeps.
//!
//! A quote binds the hash of a recent slot, which the program looks up in the `SlotHashes` sysvar.
//! LiteSVM starts with one entry and only `warp_to_slot` adds more, so [`W::at`] writes the sysvar
//! account itself: slots [`OLDEST_SLOT`] to [`NEWEST_SLOT`], each with [`slot_hash`].
//!
//! Each test prints a table: instruction, CU, transaction bytes. Lines starting `MEASURE` are the
//! figures quoted in the documents.

mod common;
use common::*;
use litesvm::LiteSVM;
use pqtlsn_attest::host::{CollateralV3, HostSha};
use pqtlsn_attest::{binding, test_pki};
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_client::{attest, canned, net, program_data, token, Ix, DREGG_MINT_MAINNET, TOKEN_2022};
use pqtlsn_sol_seat::commit::{self, Bond, Commitment};
use pqtlsn_sol_seat::jorts::JortsKey;
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use pqtlsn_sol_wire::attest::{self as wa, appraisal as ap, attestation as at};
use pqtlsn_sol_wire::base58_32;
use solana_keypair::Keypair;
use std::path::PathBuf;
use std::sync::OnceLock;

const REAL_QUOTE: &[u8] = include_bytes!("../../attest/tests/data/tdx_quote");
const REAL_COLLATERAL: &str = include_str!("../../attest/tests/data/tdx_quote_collateral.json");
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

/// The builders' wallet every build these tests load pays.
const BUILDER: Address = base58_32(pqtlsn_sol_wire::account::request::BUILDER_OWNER_MAINNET.as_bytes());

struct W {
    svm: Svm,
    program: Address,
    /// The instructions of the build loaded: its id, the mint it pins, [`BUILDER`].
    ix: Ix,
    owner: Keypair,
    rows: Vec<(String, u64, usize)>,
    /// `Some(priority fee)`: [`W::send`] signs as `pqtlsn-sol` does (`net::transaction`, legacy
    /// when it fits); `None`: a v1 transaction of the SDK's.
    cli_fee: Option<u64>,
}

impl W {
    /// The production build (mainnet's mint) at an id of its own.
    fn new(so: PathBuf, unix: i64) -> Self {
        Self::at(so, unix, [0x9d; 32], DREGG_MINT_MAINNET)
    }

    /// The build at `so`, which pins `mint`, loaded at `program`.
    fn at(so: PathBuf, unix: i64, program: Address, mint: Address) -> Self {
        let mut svm = Svm(LiteSVM::new().with_precompiles());
        svm.add_program_from_file(program, &so)
            .unwrap_or_else(|e| panic!("load {}: {e:?} (build it: see sol/DEPLOY.md, attested seats)", so.display()));
        let owner = Keypair::new();
        svm.airdrop(&owner.pubkey(), 100_000_000_000).unwrap();
        let mut w = Self { svm, program, ix: Ix::new(program, mint, BUILDER), owner, rows: Vec::new(), cli_fee: None };
        w.set_clock(SLOT, unix);
        // The `SlotHashes` sysvar account as a validator serialises it: a count, then (slot, hash)
        // newest first, in an account of the sysvar's full size.
        let mut data = (NEWEST_SLOT - OLDEST_SLOT + 1).to_le_bytes().to_vec();
        for slot in (OLDEST_SLOT..=NEWEST_SLOT).rev() {
            data.extend(slot.to_le_bytes());
            data.extend(slot_hash(slot));
        }
        data.resize(20_488, 0);
        let sysvar_owner = base58_32(b"Sysvar1111111111111111111111111111111111111");
        w.svm.set_account(wa::SLOT_HASHES, account(&sysvar_owner, 1, data)).unwrap();
        let held = w.svm.get_account(&wa::SLOT_HASHES).unwrap();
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
        match self.cli_fee {
            Some(fee) => self.send_cli(label, ixs, &payer, fee),
            None => self.send_as(label, ixs, &payer),
        }
    }

    /// The transaction `pqtlsn-sol` signs of `ixs` (`net::transaction`, which `net::Chain::send`
    /// submits) with a priority fee of `fee`, on a cluster with v1 transactions, paid by `payer`,
    /// asking what `net::Chain::send` asks: the units its simulation under the most a transaction
    /// may ask used, and the margin (`soltx::cu_limit`).
    fn send_cli(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, fee: u64) -> Result<u64, (u64, String)> {
        use pqtlsn_sol_seat::soltx;
        self.svm.expire_blockhash();
        let kp = soltx::Keypair::from_seed(payer.secret_bytes());
        let bh = self.svm.latest_blockhash().to_bytes();
        let (probe, _) = net::transaction(ixs, &[&kp], &bh, fee, soltx::CU_MAX, || Ok(true)).map_err(|e| (0, e))?;
        let probe: solana_transaction::versioned::VersionedTransaction = wincode::deserialize(&probe.bytes).unwrap();
        let limit = match self.svm.simulate_transaction(probe) {
            Ok(s) => soltx::cu_limit(s.meta.compute_units_consumed),
            Err(e) => return Err((e.meta.compute_units_consumed, format!("simulated: {:?} {}", e.err, e.meta.logs.join("\n")))),
        };
        let (signed, format) = net::transaction(ixs, &[&kp], &bh, fee, limit, || Ok(true)).map_err(|e| (0, e))?;
        let tx: solana_transaction::versioned::VersionedTransaction = wincode::deserialize(&signed.bytes).unwrap();
        let label = format!("{label} [{format}, {limit} CU asked]");
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                self.rows.push((label, m.compute_units_consumed, signed.bytes.len()));
                Ok(m.compute_units_consumed)
            }
            Err(e) => {
                self.rows.push((format!("{label} (refused)"), e.meta.compute_units_consumed, signed.bytes.len()));
                Err((e.meta.compute_units_consumed, format!("{:?} {}", e.err, e.meta.logs.join("\n"))))
            }
        }
    }

    /// One v1 transaction of `ixs`, paid and signed by `payer` alone.
    fn send_as(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair) -> Result<u64, (u64, String)> {
        self.send_signed(label, ixs, &[payer])
    }

    /// [`W::send_as`] signed by `signers`, the first paying.
    fn send_signed(&mut self, label: &str, ixs: &[Instruction], signers: &[&Keypair]) -> Result<u64, (u64, String)> {
        self.svm.expire_blockhash();
        let tx = v1_tx(ixs, signers, self.svm.latest_blockhash()).map_err(|e| (0, e))?;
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
        let create = self.ix.create_seat(self.owner.pubkey(), &GENESIS, pk, 10, 1_000_000, link);
        self.send("CreateSeat", &[create]).unwrap();
        self.ix.pdas.seat(&self.owner.pubkey(), &GENESIS, pk, 10, 1_000_000, link)
    }

    /// The `REPORTDATA` of a quote for the seat key `pk` and link key hash `link` on this program,
    /// binding `hash` as its slot hash.
    fn report_data(&self, pk: &[u8; 40], link: &[u8; 32], hash: &[u8; 32]) -> [u8; 64] {
        binding::report_data(&HostSha, &self.program, &GENESIS, pk, link, hash)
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

    /// Post `c` as `pqtlsn-sol seat attest collateral post` does: [`attest::post_plan`] over the accounts
    /// the program holds, sending only what is missing or newer. Returns the items sent.
    fn post_all(&mut self, quote: &[u8], c: &CollateralV3, root: &[u8; 64]) -> usize {
        // The collateral is the quote's (`seat attest collateral post --quote` checks the same).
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
        let held = |a: &Address| svm.get_account(a).filter(|x| x.owner == sdk(&program) && x.lamports > 0).map(|x| x.data);
        attest::post_plan(&self.program, &self.owner.pubkey(), c, root, self.now(), 0, held).unwrap()
    }

    /// One collateral item as `seat attest collateral post` sends it: one transaction, or a buffer's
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
    let bytes = wincode::serialize(&v1_tx(&ixs, &[&w.owner], w.svm.latest_blockhash()).unwrap()).unwrap().len();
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
    base58_32(pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM.as_bytes())
}

fn test_root_so() -> PathBuf {
    so("SOL_PQTLSN_ATTEST_SO", "pqtlsn_sol_program_attest_test.so")
}

/// The test-root build at its id, a day after the default collateral's issue.
fn test_world() -> (W, test_pki::Spec) {
    let spec = test_pki::Spec::default();
    (W::at(test_root_so(), spec.issued + DAY, test_root_program(), test_mint()), spec)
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
    let mut w = W::at(test_root_so(), spec.issued + DAY, [0x9d; 32], test_mint());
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
    assert!(wa::attested_seat(&seat, &s.data, &a, SLOT, now, &wa::INTEL_ROOT).is_none(), "a test-root record is never Intel's");
    assert_eq!(a[at::APPRAISAL + ap::ROOT..at::APPRAISAL + ap::ROOT + 32], wa::TEST_ROOT);
    let got = wa::attested_seat(&seat, &s.data, &a, SLOT, now, &wa::TEST_ROOT).expect("attested");
    let i64_at = |o: usize| i64::from_le_bytes(a[o..o + 8].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(a[o..o + 8].try_into().unwrap());

    // What the checker returns for this quote against this collateral, off-chain.
    let rd = w.report_data(&pk, &link, &slot_hash(NEWEST_SLOT));
    let want = pqtlsn_attest::host::check_quote_under(&quote, &c, now, &rd, &TEST_ROOT).unwrap();
    let q = pqtlsn_attest::quote::Quote::parse(&quote).unwrap();
    assert_eq!((want.image, want.platform), (binding::image(&HostSha, &q), binding::platform(&HostSha, &q)));
    assert_eq!((got.tee, got.evidence, got.algorithm), (wa::TEE_TDX, 1, 1));
    assert_eq!((got.evidence, got.algorithm), (want.evidence, want.algorithm));
    assert_eq!((got.measurement_version, *got.image, *got.platform), (3, want.image, want.platform));
    assert_eq!(got.measurement_version, binding::MEASUREMENT_VERSION);
    assert_eq!((got.status, want.status), (pqtlsn_attest::STATUS_SW_HARDENING_NEEDED, pqtlsn_attest::STATUS_SW_HARDENING_NEEDED));
    assert_eq!((got.tcb_date, got.tcb_eval), (want.tcb_date, want.tcb_eval));
    assert_eq!(got.tcb_eval, 17);
    assert_eq!(got.advisory_ids().collect::<Vec<_>>(), want.advisories.ids());
    assert_eq!((got.advisory_ids().collect::<Vec<_>>(), got.advisories_incomplete), (vec![1312, 42], false));
    assert_eq!((i64_at(at::COLLATERAL_ISSUED), want.collateral_issued), (spec.issued, spec.issued));
    assert_eq!((*got.fmspc, *got.ppid_hash), (want.fmspc, want.ppid_hash));
    assert_eq!((*got.fmspc, *got.ppid_hash), (test_pki::FMSPC, pqtlsn_attest::Sha256::hashv(&HostSha, &[&[9u8; 16]])));
    assert_eq!((got.pck_ca, got.sgx_type, got.platform_flags), (want.pck_ca, want.sgx_type, want.platform_flags));
    assert_eq!((*got.mrowner, want.mrowner), ([0x77; 48], [0x77; 48]));
    assert_eq!(a[at::QUOTE_DIGEST..at::QUOTE_DIGEST + 32], want.quote_digest);
    assert_eq!(a[at::LINK_KEY_HASH..at::LINK_KEY_HASH + 32], link);
    assert_eq!(a[at::PK..at::PK + 40], pk);
    assert_eq!(a[at::PAYER..at::PAYER + 32], owner, "the owner paid the record's rent at its first registration");
    assert_eq!(&a[at::ENDPOINT..at::ENDPOINT + 18], b"seat.example:47910");
    assert!(a[at::ENDPOINT + 18..at::ENDPOINT + 64].iter().chain(&a[at::BUMP + 1..at::APPRAISAL]).all(|&b| b == 0));
    assert!(a[at::APPRAISAL + ap::N_ADVISORIES + 1..at::APPRAISAL + ap::IMAGE].iter().all(|&b| b == 0));
    // When: this slot and time, the slot the quote bound, and two days of validity.
    assert_eq!((u64_at(at::SLOT), got.unix, u64_at(at::QUOTE_SLOT)), (SLOT, now, NEWEST_SLOT));
    assert_eq!(i64_at(at::VALID_UNTIL), now + pqtlsn_attest::ATTESTATION_PERIOD_S);
    assert_eq!(pqtlsn_attest::ATTESTATION_PERIOD_S, 2 * DAY);
    // The seat account holds the same time: it releases until then.
    assert_eq!(i64::from(w.attested_until(&seat)), i64_at(at::VALID_UNTIL));

    // Expiry: it counts from the registration for two days, and not one second more.
    let at_time = |t: i64| wa::attested_seat(&seat, &s.data, &a, SLOT, t, &wa::TEST_ROOT).is_some();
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
    let fake: Address = [0xfa; 32];
    let real = w.svm.get_account(&wa::SLOT_HASHES).unwrap();
    w.svm.set_account(fake, solana_account::Account { owner: sdk(&[0xfb; 32]), ..real }).unwrap();
    let at_sysvar = ixs[1].accounts.iter().position(|m| m.address == wa::SLOT_HASHES).expect("the sysvar is an account");
    ixs[1].accounts[at_sysvar].address = fake;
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
    // With both replaced a seat registers again, and its record carries the lower number: the seat
    // registered under the revoked signer's documents renews under the replacement's (a renewal
    // writes the evaluation it was checked against), and so does a new one.
    w.send("Renew (the earlier seat, under a lower number)", &register(&w)).unwrap_or_else(|(_, e)| panic!("{e}"));
    let pk2 = [0x63u8; 40];
    let (quote3, _) = w.quote(&pk2, &link, NEWEST_SLOT, &second);
    let seat2 = w.seat(&pk2, &link);
    let ixs = w.register(&owner, &seat2, &quote3, &link, b"", NEWEST_SLOT);
    w.send("Register (a new seat, after the replacement)", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    let a = w.attestation(&seat2);
    assert_eq!(u32::from_le_bytes(a[at::APPRAISAL + ap::TCB_EVAL..at::APPRAISAL + ap::TCB_EVAL + 4].try_into().unwrap()), spec.eval - 1);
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
    assert_eq!(w.attestation(&seat)[at::APPRAISAL + ap::STATUS], pqtlsn_attest::STATUS_UP_TO_DATE);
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

/// Renewal: anyone may send fresh evidence of the same TD for a seat that is registered. Which TD
/// the record names is fixed at its creation for everyone, its owner included; a renewal writes
/// the fresh appraisal, worse than the record's or not; only the owner moves the endpoint hint.
#[test]
fn test_pki_anyone_renews_and_nobody_changes_the_td_the_record_names() {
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
    assert_eq!(
        (i64_at(&first, at::APPRAISAL + ap::UNIX), u64_at(&first, at::QUOTE_SLOT), u64_at(&first, at::SLOT)),
        (first_time, NEWEST_SLOT - 5, SLOT)
    );

    // A day later a stranger sends a fresh quote of the same TD, bound to a newer slot's hash.
    let stranger = w.stranger();
    let payer = stranger.pubkey();
    w.set_clock(SLOT + 1, first_time + DAY);
    let (fresh, _) = w.quote(&pk, &link, NEWEST_SLOT, &spec);
    let ixs = w.register(&payer, &seat, &fresh, &link, endpoint, NEWEST_SLOT);
    let cu = w.send_as("Renew (a stranger, fresh quote)", &ixs, &stranger).unwrap_or_else(|(_, e)| panic!("{e}"));
    println!("MEASURE renewal by a stranger, test-PKI quote, test-root build: {cu} CU, 1 transaction of {} B", w.rows.last().unwrap().2);
    let renewed = w.attestation(&seat);
    assert_eq!(i64_at(&renewed, at::APPRAISAL + ap::UNIX), first_time + DAY);
    assert_eq!(i64_at(&renewed, at::VALID_UNTIL), first_time + DAY + pqtlsn_attest::ATTESTATION_PERIOD_S);
    assert_eq!((u64_at(&renewed, at::QUOTE_SLOT), u64_at(&renewed, at::SLOT)), (NEWEST_SLOT, SLOT + 1));
    assert_ne!(renewed[at::QUOTE_DIGEST..at::QUOTE_DIGEST + 32], first[at::QUOTE_DIGEST..at::QUOTE_DIGEST + 32], "another quote");
    // Everything a renewal may not choose is as it was: the seat, key, payer (the owner, though a
    // stranger renewed) and link key; the endpoint; the appraisal but its time (between them: slot,
    // valid until, quote slot, collateral issue date, quote digest).
    assert_eq!(renewed[..at::SLOT], first[..at::SLOT]);
    assert_eq!(renewed[at::ENDPOINT..at::APPRAISAL + ap::UNIX], first[at::ENDPOINT..at::APPRAISAL + ap::UNIX]);
    assert_eq!(renewed[at::APPRAISAL + ap::TCB_EVAL..], first[at::APPRAISAL + ap::TCB_EVAL..]);
    // A consumer reads it past the first registration's two days.
    let s = w.svm.get_account(&seat).unwrap().data;
    let read_at = first_time + 2 * DAY + 1;
    assert!(wa::attested_seat(&seat, &s, &first, SLOT, read_at, &wa::TEST_ROOT).is_none());
    assert!(wa::attested_seat(&seat, &s, &renewed, SLOT, read_at, &wa::TEST_ROOT).is_some());

    assert_eq!(i64::from(w.attested_until(&seat)), first_time + DAY + pqtlsn_attest::ATTESTATION_PERIOD_S, "the seat releases until then");

    // A quote from another TD (another MRTD: another measurement) binding the same key: any TD
    // can quote a seat's public key. Nobody registers it, the owner neither: after a release it
    // would change what a consumer reads of the answers the seat already gave.
    const ANOTHER_TD: &str = "the evidence is not of the TD the record names";
    let other_td = test_pki::Spec { mrtd: [0xbd; 48], ..spec.clone() };
    let (other, _) = w.quote(&pk, &link, NEWEST_SLOT, &other_td);
    let by_stranger = w.register(&payer, &seat, &other, &link, endpoint, NEWEST_SLOT);
    assert_refused(w.send_as("Register (a stranger, another measurement)", &by_stranger, &stranger), ANOTHER_TD);
    let by_owner = w.register(&owner, &seat, &other, &link, endpoint, NEWEST_SLOT);
    assert_refused(w.send("Register (the owner, another measurement)", &by_owner), ANOTHER_TD);
    // Nor a quote of the same image on another instance (MROWNER).
    let (moved_td, _) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { mrowner: [5; 48], ..spec.clone() });
    let ixs = w.register(&owner, &seat, &moved_td, &link, endpoint, NEWEST_SLOT);
    assert_refused(w.send("Register (the owner, another MROWNER)", &ixs), ANOTHER_TD);
    // A stranger's renewal is checked like any registration: a debug TD's quote is refused.
    let (dbg, _) = w.quote(&pk, &link, NEWEST_SLOT, &test_pki::Spec { td_attributes: [1, 0, 0, 0x10, 0, 0, 0, 0], ..spec.clone() });
    let ixs = w.register(&payer, &seat, &dbg, &link, endpoint, NEWEST_SLOT);
    assert_refused(w.send_as("Renew (a stranger, debug TD)", &ixs, &stranger), "debug TD");
    // The endpoint hint is the owner's: a stranger's renewal keeps it.
    let ixs = w.register(&payer, &seat, &fresh, &link, b"elsewhere.example:1", NEWEST_SLOT);
    assert_not_the_owners(w.send_as("Register (a stranger, another endpoint)", &ixs, &stranger));
    assert_eq!(w.attestation(&seat), renewed, "the record is as the renewal left it");
    let ixs = w.register(&owner, &seat, &fresh, &link, b"elsewhere.example:1", NEWEST_SLOT);
    w.send("Renew (the owner, another endpoint)", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    let moved = w.attestation(&seat);
    assert_eq!(&moved[at::ENDPOINT..at::ENDPOINT + 19], b"elsewhere.example:1");
    assert_eq!(moved[..at::SLOT], renewed[..at::SLOT], "what the record says of the TD is as it was");

    // Intel's next evaluation, posted by anyone: the same TD renews under it, and the record says so.
    let next = test_pki::Spec { eval: spec.eval + 1, issued: spec.issued + DAY + 3_600, ..spec.clone() };
    let (q, c) = w.quote(&pk, &link, NEWEST_SLOT, &next);
    w.post_all(&q, &c, &TEST_ROOT);
    let ixs = w.register(&payer, &seat, &q, &link, b"elsewhere.example:1", NEWEST_SLOT);
    w.send_as("Renew (a stranger, the next evaluation)", &ixs, &stranger).unwrap_or_else(|(_, e)| panic!("{e}"));
    let under_next = w.attestation(&seat);
    assert_eq!(u32::from_le_bytes(under_next[at::APPRAISAL + ap::TCB_EVAL..at::APPRAISAL + ap::TCB_EVAL + 4].try_into().unwrap()), spec.eval + 1);
    // A renewal says what the platform is now, worse or not. The same TD matched to an older TCB
    // level (as a host could have it quoted), then once Intel rates its level worse: each renews,
    // the owner's or a stranger's, and the record says so; which TD it names does not move.
    for (what, worse, by) in [
        ("an older TCB date", test_pki::Spec { level_date: "2023-11-14T00:00:00Z", issued: next.issued + 3_600, ..next.clone() }, &stranger),
        ("a worse status", test_pki::Spec { status: "SWHardeningNeeded", issued: next.issued + 7_200, ..next.clone() }, &w.owner.insecure_clone()),
    ] {
        let (q, c) = w.quote(&pk, &link, NEWEST_SLOT, &worse);
        w.post_all(&q, &c, &TEST_ROOT);
        let ixs = w.register(&by.pubkey(), &seat, &q, &link, b"elsewhere.example:1", NEWEST_SLOT);
        w.send_as(&format!("Renew ({what})"), &ixs, by).unwrap_or_else(|(_, e)| panic!("{what}: {e}"));
        let now = w.attestation(&seat);
        assert_eq!(now[..at::SLOT], under_next[..at::SLOT], "{what}: the TD the record names");
        assert_eq!(now[at::ENDPOINT..at::ENDPOINT + 64], under_next[at::ENDPOINT..at::ENDPOINT + 64], "{what}: the owner's endpoint");
        if worse.status == "SWHardeningNeeded" {
            assert_eq!(now[at::APPRAISAL + ap::STATUS], pqtlsn_attest::STATUS_SW_HARDENING_NEEDED, "{what}");
        } else {
            let date = |d: &[u8]| i64::from_le_bytes(d[at::APPRAISAL + ap::TCB_DATE..at::APPRAISAL + ap::TCB_DATE + 8].try_into().unwrap());
            assert!(date(&now) < date(&under_next), "{what}: the older date is the record's");
        }
    }
    w.print();
}

/// A seat whose platform status slipped renews honestly, and the consumers' floors decide its
/// answers from then on: a renewal under a worse status is taken, the next commitment carries that
/// appraisal and a consumer that takes only `UpToDate` refuses its answer, while the answer
/// committed before the renewal keeps the appraisal it was taken under and that consumer still
/// takes it.
#[test]
fn test_pki_a_renewal_under_a_worse_status_moves_the_next_answers_only() {
    let (mut w, spec) = test_world();
    let (m, platform) = measured(&spec);
    let c = w.consumer(&[m], &[platform]);
    w.set_policy_up_to_date_only(&c, &[m], &[platform]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let link = [0x2c; 32];
    let seat = w.attested_seat(td_key(), &link, &spec);
    assert_eq!(w.attestation(&seat)[at::APPRAISAL + ap::STATUS], pqtlsn_attest::STATUS_UP_TO_DATE);

    // An answer committed while the platform is up to date: the consumer takes it.
    let (req1, s1) = w.committed(&c, 1, &seat, td_key(), 1);
    w.release(req1, &seat, &s1).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.open(req1);
    w.use_attested(&c, 1).unwrap_or_else(|(_, e)| panic!("an up-to-date answer: {e}"));

    // Intel now rates the platform's level worse; a fresh quote of the same TD renews under it.
    let worse = test_pki::Spec { status: "SWHardeningNeeded", issued: spec.issued + 3_600, ..spec.clone() };
    w.set_clock(SLOT, w.now() + 7_200);
    let (q, collateral) = w.quote(&td_key().public_key(), &link, NEWEST_SLOT, &worse);
    w.post_all(&q, &collateral, &TEST_ROOT);
    w.renew(&seat, td_key(), &link, &worse).unwrap_or_else(|(_, e)| panic!("a renewal under a worse status: {e}"));
    assert_eq!(w.attestation(&seat)[at::APPRAISAL + ap::STATUS], pqtlsn_attest::STATUS_SW_HARDENING_NEEDED);

    // The next answer is committed under the new appraisal, and the consumer's floor refuses it.
    let (req2, s2) = w.committed(&c, 2, &seat, td_key(), 2);
    w.release(req2, &seat, &s2).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.open(req2);
    assert_eq!(w.data(&req2)[rq::STATE], rq::FULFILLED);
    assert_custom(w.use_attested(&c, 2), 10 + pqtlsn_sol_consumer::attested::Refusal::Tcb as u32, "an answer under the slipped status");

    // The answer committed before the renewal keeps its own copy: the same floor takes it.
    let strict = pqtlsn_sol_consumer::attested::AttestWant {
        root: wa::TEST_ROOT,
        images: &[m],
        platforms: &[platform],
        min_tcb_date: 0,
        up_to_date_only: true,
        min_tcb_eval: 0,
        refused_advisories: &[],
        fmspcs: &[],
        ppid_hashes: &[],
        mrowners: &[],
        classical_until: i64::MAX,
    };
    let (d1, d2) = (w.data(&req1), w.data(&req2));
    assert_eq!(pqtlsn_sol_consumer::attested::check_attested(&d1, &strict).map(|a| a.status), Ok(pqtlsn_attest::STATUS_UP_TO_DATE));
    assert_eq!(pqtlsn_sol_consumer::attested::check_attested(&d2, &strict).map(|a| a.status), Err(pqtlsn_sol_consumer::attested::Refusal::Tcb));
    w.print();
}

/// `seat attest collateral post` twice: the second finds everything held and sends nothing; a newer TCB
/// info and QE identity (issued an hour later) are the only items it sends then. And
/// `seat attest register --create`: CreateSeat, the precompile and RegisterAttestedSeat in one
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
    let create = attest::SeatArg::Create { genesis: GENESIS, pk, height: 10, expiry: 1_000_000 };
    let (seat, ixs) = attest::register_seat(&w.ix, &owner, &create, &quote, &link, b"seat.example:47910", NEWEST_SLOT, &TEST_ROOT).unwrap();
    assert_eq!(ixs.len(), 3);
    assert_eq!(seat, w.ix.pdas.seat(&owner, &GENESIS, &pk, 10, 1_000_000, &link), "the address a seat derives for itself");
    let cu = w.send("CreateSeat+RegisterAttestedSeat", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.print();
    println!("MEASURE CreateSeat+RegisterAttestedSeat, test-PKI quote, test-root build: {cu} CU, 1 transaction of {} B", w.rows.last().unwrap().2);
    let s = w.svm.get_account(&seat).unwrap();
    assert_eq!(pqtlsn_sol_wire::account::seat::link_key(&s.data), Some(link), "the seat names the link key the quote bound");
    let a = w.attestation(&seat);
    assert!(wa::attested_seat(&seat, &s.data, &a, SLOT, w.now(), &wa::TEST_ROOT).is_some());
    // The same transaction for Intel's real quote (Phala's, a 1,269-byte PCK leaf) fits too.
    let create = attest::SeatArg::Create { genesis: GENESIS, pk, height: 10, expiry: 1_000_000 };
    let (_, ixs) = attest::register_seat(&w.ix, &owner, &create, REAL_QUOTE, &link, &[b'x'; 64], NEWEST_SLOT, &INTEL_ROOT).unwrap();
    let tx = v1_tx(&ixs, &[&w.owner], w.svm.latest_blockhash()).unwrap();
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

/// Intel's real collateral posted through the transactions `pqtlsn-sol seat attest collateral post`
/// sends (`net::transaction`: legacy where one fits, the compute budget beside the caller's
/// instructions; else v1), with and without a priority fee. Every secp256r1 precompile instruction
/// names the program instruction holding its messages by index, so the sender must leave each
/// instruction where the builder put it: the stage-4 sender put the compute budget first in a
/// legacy transaction, and the CA and CRL posts, which fit one, failed in the precompile.
#[test]
fn real_pcs_collateral_posts_through_the_cli_sender() {
    let c = recorded_pcs();
    for fee in [0, 7_772] {
        let mut w = W::new(so("SOL_PQTLSN_SO", "pqtlsn_sol_program.so"), PCS_FETCHED);
        w.cli_fee = Some(fee);
        let items = attest::collateral_items(&w.program, &w.owner.pubkey(), &c, &INTEL_ROOT).unwrap();
        for it in &items {
            w.send_item(it).unwrap_or_else(|e| panic!("priority fee {fee}: {}: {e}", it.label));
            assert!(w.svm.get_account(&it.held).is_some_and(|a| a.lamports > 0), "{} held", it.label);
        }
        w.print();
        assert!(w.rows.iter().any(|(l, ..)| l.contains("[legacy,")), "some item went as a legacy transaction");
        let (again, skipped) = w.plan(&c, &INTEL_ROOT);
        assert_eq!((again.len(), skipped.len()), (0, 6), "priority fee {fee}");
    }
}

/// Item 2 of the waste audit: a keeper (`collateral keep`, `attest::post_plan` at
/// `attest::REFRESH_AGE_S`) posts Intel's re-issue of the TCB info and the QE identity only when
/// the chain's copy is three days old, and at once when the re-issue says something the chain's
/// copy does not (here a TCB level's status); `collateral post` (age 0) posts every newer one.
#[test]
fn a_keeper_posts_a_reissue_when_the_chains_copy_is_due_or_says_less() {
    let c = recorded_pcs();
    let mut w = W::new(so("SOL_PQTLSN_SO", "pqtlsn_sol_program.so"), PCS_FETCHED);
    for it in &attest::collateral_items(&w.program, &w.owner.pubkey(), &c, &INTEL_ROOT).unwrap() {
        w.send_item(it).unwrap_or_else(|e| panic!("{}: {e}", it.label));
    }
    // Intel's issue of the same documents `days` later (it issues them anew for every fetch).
    let reissue = |days: u32| {
        let mut r = recorded_pcs();
        for (doc, at) in [(&mut r.tcb_info, "T20:53:22Z"), (&mut r.qe_identity, "T20:31:40Z")] {
            *doc = doc.replace(&format!("\"issueDate\":\"2026-12-10{at}\""), &format!("\"issueDate\":\"2026-12-{}{at}\"", 10 + days));
            *doc = doc.replace(&format!("\"nextUpdate\":\"2027-01-09{at}\""), &format!("\"nextUpdate\":\"2027-01-{:02}{at}\"", 9 + days));
        }
        r
    };
    let program = w.program;
    let plan = |w: &W, c: &CollateralV3, now: i64, age: i64| {
        let held = |a: &Address| w.svm.get_account(a).filter(|x| x.owner == sdk(&program) && x.lamports > 0).map(|x| x.data);
        let (send, _) = attest::post_plan(&program, &w.owner.pubkey(), c, &INTEL_ROOT, now, age, held).unwrap();
        send.iter().map(|i| i.label).collect::<Vec<_>>()
    };
    let docs = ["PostTdxTcbInfo", "PostTdxQeIdentity"];
    let tcb_issued = 1_796_936_002; // 2026-12-10T20:53:22Z, the held TCB info's issueDate
                                    // A day later, the same verdicts: the keeper posts nothing; `collateral post` both.
    let day1 = reissue(1);
    assert!(plan(&w, &day1, tcb_issued + 86_400 + 600, attest::REFRESH_AGE_S).is_empty());
    assert_eq!(plan(&w, &day1, tcb_issued + 86_400 + 600, 0), docs);
    // The held copies three days old: both posted.
    let day3 = reissue(3);
    assert_eq!(plan(&w, &day3, tcb_issued + attest::REFRESH_AGE_S + 600, attest::REFRESH_AGE_S), docs);
    // A day later with a TCB level's status changed: the TCB info at once, the QE identity not.
    let mut changed = reissue(1);
    changed.tcb_info = changed.tcb_info.replacen("\"tcbStatus\":\"UpToDate\"", "\"tcbStatus\":\"OutOfDate\"", 1);
    assert_ne!(changed.tcb_info, day1.tcb_info);
    assert_eq!(plan(&w, &changed, tcb_issued + 86_400 + 600, attest::REFRESH_AGE_S), ["PostTdxTcbInfo"]);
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
    let create = attest::SeatArg::Create { genesis: GENESIS, pk, height: 10, expiry: 1_000_000 };
    let owner = w.owner.pubkey();
    let (seat, ixs) = attest::register_seat(&w.ix, &owner, &create, &quote, &link, b"seat.example:47910", NEWEST_SLOT, &TEST_ROOT).unwrap();
    w.send("CreateSeat+RegisterAttestedSeat", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.print();
    let s = w.svm.get_account(&seat).unwrap();
    let a = w.attestation(&seat);
    assert!(wa::attested_seat(&seat, &s.data, &a, SLOT, w.now(), &wa::TEST_ROOT).is_some());
}

// --- Answers accepted by measurement: requests, releases and the example consumer -----------------

const SERVER_NAME: &[u8] = b"api.example.com";
const SPKI: [u8; 32] = [0x5a; 32];
const PROVER_FEE: u64 = 1_000_000;
const SEAT_FEE: u64 = 100_000;
/// Slots from a request's creation to its deadline.
const DEADLINE_IN: u64 = 2_000;
/// The first expiry of [`W::seat`]'s seats.
const SEAT_EXPIRY: u64 = 1_000_000;

/// The mint the test-root build pins: devnet's, which `.github/workflows/ci.yml` builds it with.
fn test_mint() -> Address {
    base58_32(pqtlsn_sol_wire::cluster::DEVNET.mint.as_bytes())
}

/// The request a pool prover reads from the account: a GET with no private bytes.
fn template_bytes() -> Vec<u8> {
    let text = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";
    [&(text.len() as u32).to_be_bytes()[..], text, &0u32.to_be_bytes()].concat()
}

fn price_query() -> pqtlsn_sol_extract::Query {
    use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, true).unwrap()
}

/// The server's answer, dated 400 s before [`test_world`]'s clock (`Spec::default().issued + DAY`).
const ANSWER_DATE: i64 = 1_750_086_000;
fn answer() -> Vec<u8> {
    let body = "{\"data\":{\"symbol\":\"DREGG\",\"price\":0.0421}}";
    format!(
        "HTTP/1.1 200 OK\r\nDate: Mon, 16 Jun 2025 15:00:00 GMT\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The image and the platform of the TD `spec` describes.
fn measured(spec: &test_pki::Spec) -> ([u8; 32], [u8; 32]) {
    let (quote, _) = test_pki::make(spec);
    let q = pqtlsn_attest::quote::Quote::parse(&quote).unwrap();
    (binding::image(&HostSha, &q), binding::platform(&HostSha, &q))
}

/// The Jorts key a TD of these tests made inside.
fn td_key() -> &'static JortsKey {
    static K: OnceLock<JortsKey> = OnceLock::new();
    K.get_or_init(|| JortsKey::generate([0x7d; 32], [0x40; 20], 10))
}

/// A Jorts key its host made outside any TD.
fn host_key() -> &'static JortsKey {
    static K: OnceLock<JortsKey> = OnceLock::new();
    K.get_or_init(|| JortsKey::generate([0x05; 32], [0x41; 20], 10))
}

/// Another key made outside any TD.
fn other_key() -> &'static JortsKey {
    static K: OnceLock<JortsKey> = OnceLock::new();
    K.get_or_init(|| JortsKey::generate([0x06; 32], [0x42; 20], 10))
}

/// The example consumer (`sol/consumer`), set to ask any seat and to take an answer by
/// measurement: the world's owner is its upgrade authority and its admin.
struct Consumer {
    program: Address,
    account: Address,
    token: Address,
    policy: Address,
}

impl W {
    fn data(&self, a: &Address) -> Vec<u8> {
        self.svm.get_account(a).map(|a| a.data).unwrap_or_default()
    }

    fn balance(&self, token_account: &Address) -> u64 {
        token::amount(&self.data(token_account))
    }

    fn put(&mut self, at: Address, data: Vec<u8>) {
        self.svm.set_account(at, account(&TOKEN_2022, 10_000_000, data)).unwrap();
    }

    /// Load the example consumer, pinned to no seat and accepting `images` on `platforms` under
    /// the test root, with a token account that funds its requests; and place the mint and the builders'
    /// account every request needs.
    fn consumer(&mut self, images: &[[u8; 32]], platforms: &[[u8; 32]]) -> Consumer {
        use pqtlsn_sol_consumer::{attested_policy as P, layout as L};
        let (mint, me) = (self.ix.mint, self.owner.pubkey());
        self.put(mint, token::mint(&mint, 10_000_000_000));
        self.put(self.ix.builder_token(), token::associated_account(&mint, &self.ix.builder, 0));
        let program: Address = [0xc0; 32];
        self.svm
            .add_program_from_file(program, so("SOL_PQTLSN_CONSUMER_SO", "pqtlsn_sol_consumer_attest_test.so"))
            .expect("the example consumer built for the test-root program id");
        let pd = program_data(&program);
        let mut a = self.svm.get_account(&pd).unwrap();
        a.data[12] = 1;
        a.data[13..45].copy_from_slice(&me);
        self.svm.set_account(pd, a).unwrap();
        let account = pqtlsn_sol_client::pda(&[L::SEED], &program);
        let policy = pqtlsn_sol_client::pda(&[P::SEED], &program);
        // Init: an answer may be 30 days old by the server's Date; any seat (the zero address).
        let (tpl, url) = (template_bytes(), b"https://api.example.com/v1/price?symbol=DREGG");
        let mut d = vec![0u8];
        d.extend((30 * DAY as u32).to_le_bytes());
        d.extend(me);
        for v in [PROVER_FEE, SEAT_FEE, DEADLINE_IN] {
            d.extend(v.to_le_bytes());
        }
        // The consumer's requests are checked, as `pqtlsn-sol consumer init` makes them; tags only,
        // as for a server whose answer does not end with close_notify (the records here do not).
        d.push(rq::CHECK_TAGS);
        // The suite they declare: the records here are sealed under ChaCha20-Poly1305.
        d.push(rq::SUITE_CHACHA20_POLY1305);
        let (records, bytes) = rq::default_limits(1);
        d.extend(records.to_le_bytes());
        d.extend(bytes.to_le_bytes());
        d.extend([0u8; 32]);
        d.extend(SPKI);
        d.push(SERVER_NAME.len() as u8);
        d.extend(SERVER_NAME);
        d.extend((tpl.len() as u16).to_le_bytes());
        d.extend(&tpl);
        d.extend((url.len() as u16).to_le_bytes());
        d.extend(url);
        d.extend(price_query().encode());
        let authority = |extra: &[AccountMeta], target: Address| {
            let mut m = vec![AccountMeta::writable_signer(me), AccountMeta::writable(target)];
            m.extend_from_slice(extra);
            m.push(AccountMeta::readonly(pd));
            m
        };
        let system = AccountMeta::readonly(pqtlsn_sol_client::SYSTEM);
        let init = Instruction { program, accounts: authority(std::slice::from_ref(&system), account), data: d };
        self.send("consumer Init", &[init]).unwrap_or_else(|(_, e)| panic!("{e}"));
        let token = unique();
        self.put(token, token::account(&mint, &account, 100 * (PROVER_FEE + SEAT_FEE)));
        let c = Consumer { program, account, token, policy };
        self.set_policy(&c, images, platforms, false).unwrap_or_else(|(_, e)| panic!("{e}"));
        c
    }

    /// The consumer's upgrade authority pins its attested policy (`InitAttested`), or with `set`
    /// replaces it whole (`SetAttested`): `images` on `platforms` under the test root, nothing
    /// else asked.
    fn set_policy(&mut self, c: &Consumer, images: &[[u8; 32]], platforms: &[[u8; 32]], set: bool) -> Result<u64, (u64, String)> {
        self.set_policy_with(c, images, platforms, set, false)
    }

    /// [`Self::set_policy`] replacing the policy with one that takes `UpToDate` platforms only.
    fn set_policy_up_to_date_only(&mut self, c: &Consumer, images: &[[u8; 32]], platforms: &[[u8; 32]]) -> Result<u64, (u64, String)> {
        self.set_policy_with(c, images, platforms, true, true)
    }

    fn set_policy_with(
        &mut self,
        c: &Consumer,
        images: &[[u8; 32]],
        platforms: &[[u8; 32]],
        set: bool,
        up_to_date_only: bool,
    ) -> Result<u64, (u64, String)> {
        use pqtlsn_sol_consumer::{attested::AttestWant, attested_policy as P};
        let want = AttestWant {
            root: wa::TEST_ROOT,
            images,
            platforms,
            min_tcb_date: 0,
            up_to_date_only,
            min_tcb_eval: 0,
            refused_advisories: &[],
            fmspcs: &[],
            ppid_hashes: &[],
            mrowners: &[],
            classical_until: i64::MAX,
        };
        let mut body = [0u8; P::INIT_MAX];
        let n = P::init_data(&want, &mut body).unwrap();
        let mut accounts = vec![AccountMeta::writable_signer(self.owner.pubkey()), AccountMeta::writable(c.policy)];
        if !set {
            accounts.push(AccountMeta::readonly(pqtlsn_sol_client::SYSTEM));
        }
        accounts.push(AccountMeta::readonly(program_data(&c.program)));
        let data = [&[if set { 6u8 } else { 4 }][..], &body[..n]].concat();
        self.send(if set { "consumer SetAttested" } else { "consumer InitAttested" }, &[Instruction { program: c.program, accounts, data }])
    }

    /// The consumer asks request `nonce` of `seat`: a pool request, the consumer its requester.
    fn ask(&mut self, c: &Consumer, nonce: u64, seat: &Address) -> Address {
        let ix = self.ix;
        let (req, bumps) = ix.pdas.request_bumps(&c.account, nonce);
        let m = |a: Address, w: bool| if w { AccountMeta::writable(a) } else { AccountMeta::readonly(a) };
        let accounts = vec![
            AccountMeta::writable_signer(self.owner.pubkey()),
            m(c.account, false),
            m(req, true),
            m(ix.pdas.escrow(&req), true),
            m(*seat, false),
            m(c.token, true),
            m(ix.mint, false),
            m(TOKEN_2022, false),
            m(pqtlsn_sol_client::SYSTEM, false),
            m(self.program, false),
            m(ix.builder_token(), false),
            m(ix.pdas.template(&c.account, &req), true),
        ];
        let ask = Instruction { program: c.program, accounts, data: [&[1u8][..], &nonce.to_le_bytes(), &[bumps.request, bumps.escrow]].concat() };
        self.send("consumer Ask", &[ask]).unwrap_or_else(|(_, e)| panic!("{e}"));
        req
    }

    /// The session whose statement the world's owner commits for `req` with `seat`: the server's
    /// [`answer`] sealed under `sats`.
    fn session(&self, req: Address, seat: &Address, sats: [u8; 32]) -> canned::Session {
        let ctx = canned::Context {
            program_id: self.program,
            genesis: GENESIS,
            request_account: req,
            submitter: self.owner.pubkey(),
            seat: *seat,
            server_id: pqtlsn_wire::digest::server_id(&Keccak256, SERVER_NAME, &SPKI).unwrap(),
            template: pqtlsn_wire::digest::template_digest(&Keccak256, &template_bytes()),
            time_unix: self.now() as u64,
        };
        canned::session(&ctx, sats, sats, canned::records(&canned::Spec::new(&answer()), &sats))
    }

    /// The release token of the seat's endorsement for `req` (the seat draws one per session).
    fn token(req: &Address) -> [u8; 32] {
        use pqtlsn_wire::Keccak;
        Keccak256.hashv(&[b"attest-test/token", req])
    }

    /// The world's owner commits `s` for `req` with the endorsement of `seat`'s `key` on `leaf`
    /// (under the lock of [`W::token`], this instance of the request, the records' `R` and a
    /// commit-by slot one commit window ahead, at most the deadline, as a seat signs it), uploading
    /// it and the records in the transactions the prover sends ([`commit::upload`], the bond's
    /// accounts for a request that takes one): the request is committed.
    fn commit(&mut self, req: Address, seat: &Address, s: &canned::Session, key: &JortsKey, leaf: u32) {
        self.try_commit(req, seat, s, key, leaf).unwrap_or_else(|(_, e)| panic!("{e}"));
        assert_eq!(self.data(&req)[rq::STATE], rq::COMMITTED);
    }

    /// [`W::commit`], the program's refusal of a transaction returned.
    fn try_commit(&mut self, req: Address, seat: &Address, s: &canned::Session, key: &JortsKey, leaf: u32) -> Result<(), (u64, String)> {
        let owner = self.owner.insecure_clone();
        self.try_commit_as(&owner, req, seat, s, key, leaf)
    }

    /// [`W::try_commit`] by the prover `prover` (the session's submitter), which signs and pays.
    fn try_commit_as(
        &mut self,
        prover: &Keypair,
        req: Address,
        seat: &Address,
        s: &canned::Session,
        key: &JortsKey,
        leaf: u32,
    ) -> Result<(), (u64, String)> {
        self.try_commit_through(prover, req, seat, s, key, leaf, None)
    }

    /// [`W::try_commit`] with `record` standing for the seat's attestation record in `Commit`.
    fn try_commit_with_record(
        &mut self,
        req: Address,
        seat: &Address,
        s: &canned::Session,
        key: &JortsKey,
        leaf: u32,
        record: Address,
    ) -> Result<(), (u64, String)> {
        let owner = self.owner.insecure_clone();
        self.try_commit_through(&owner, req, seat, s, key, leaf, Some(record))
    }

    /// [`W::try_commit_as`], `Commit` naming `record` (if given) for the seat's attestation record.
    #[allow(clippy::too_many_arguments)]
    fn try_commit_through(
        &mut self,
        prover: &Keypair,
        req: Address,
        seat: &Address,
        s: &canned::Session,
        key: &JortsKey,
        leaf: u32,
        record: Option<Address>,
    ) -> Result<(), (u64, String)> {
        let (buf, statement) = (s.buffer(), s.statement_bytes());
        let d = self.data(&req);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        let slot = self.svm.get_sysvar::<solana_clock::Clock>().slot;
        let e = s.endorsement(
            self.program,
            req,
            at(rq::CREATED_SLOT),
            u32::from_le_bytes(d[rq::ATTEMPT..rq::ATTEMPT + 4].try_into().unwrap()),
            *seat,
            (slot + pqtlsn_sol_seat::chain::commit_window(buf.len())).min(at(rq::DEADLINE_SLOT)),
        );
        let e = pqtlsn_sol_wire::release::Endorsement { lock: pqtlsn_sol_wire::release::lock(&Keccak256, &Self::token(&req)), ..e };
        let endorsement = e.in_buffer(&key.sign(leaf, &e.digest(&Keccak256), &[leaf as u8; 20]).unwrap()).unwrap();
        let owner = prover.pubkey();
        let bond = (rq::bond(&self.data(&req)) != Some(0)).then(|| {
            let b = Bond::of(&self.program, &owner, &req, &self.ix.mint);
            self.put(b.prover_token, token::account(&self.ix.mint, &owner, 10 * SEAT_FEE));
            b
        });
        let c = Commitment {
            program: self.program,
            submitter: owner,
            request: req,
            seat: *seat,
            statement: &statement,
            endorsement: &endorsement,
            records: &buf,
            opening: pqtlsn_sol_seat::commit::Opening::Posted { pad: s.pad, salt: s.salt },
            bond,
        };
        let rent = self.svm.minimum_balance_for_rent_exemption(rq::BUFFER_RECORDS + buf.len());
        let blockhash = self.svm.latest_blockhash();
        for stage in commit::upload(&c, true, rent, |ixs| v1_tx(ixs, &[prover], blockhash).is_ok()) {
            for mut ixs in stage {
                if let Some(record) = record {
                    for i in ixs.iter_mut().filter(|i| i.program == self.program && i.data.first() == Some(&pqtlsn_sol_wire::ix::COMMIT)) {
                        i.accounts[3].address = record;
                    }
                }
                self.send_as("Write/Commit", &ixs, prover)?;
            }
        }
        Ok(())
    }

    /// The consumer's request `nonce` of `seat`, committed by the world's owner with the
    /// endorsement of `seat`'s `key` on `leaf`.
    fn committed(&mut self, c: &Consumer, nonce: u64, seat: &Address, key: &JortsKey, leaf: u32) -> (Address, canned::Session) {
        let req = self.ask(c, nonce, seat);
        let s = self.session(req, seat, [nonce as u8 ^ 0x66; 32]);
        self.commit(req, seat, &s, key, leaf);
        (req, s)
    }

    /// The seat's release of `s` for `req` (its masked secret and the token of its lock), posted by
    /// the world's owner.
    fn release(&mut self, req: Address, seat: &Address, s: &canned::Session) -> Result<u64, (u64, String)> {
        self.send("Release", &[self.ix.release(self.owner.pubkey(), req, *seat, &s.masked(), &Self::token(&req))])
    }

    /// Anyone opens the released `req` to its conclusion.
    fn open(&mut self, req: Address) {
        let ix = self.ix;
        while self.data(&req)[rq::STATE] == rq::RELEASED {
            let d = self.data(&req);
            let buffer: Address = d[rq::BUFFER..rq::BUFFER + 32].try_into().unwrap();
            let budget = pqtlsn_sol_client::open_budget(d[rq::SUITE], usize::from(d[rq::N_QUERIES]));
            self.send("Open", &[ix.open(self.owner.pubkey(), req, &d, buffer, budget)]).unwrap_or_else(|(_, e)| panic!("{e}"));
        }
    }

    /// The consumer's `UseAttested` of its request `nonce`: it is given the request alone, never
    /// the seat or its record.
    fn use_attested(&mut self, c: &Consumer, nonce: u64) -> Result<u64, (u64, String)> {
        let m = AccountMeta::readonly;
        let accounts = vec![AccountMeta::writable(c.account), m(self.ix.pdas.request(&c.account, nonce)), m(c.policy)];
        self.send("consumer UseAttested", &[Instruction { program: c.program, accounts, data: [vec![5u8], nonce.to_le_bytes().to_vec()].concat() }])
    }

    /// The price the consumer holds (millionths) and the server's `Date` it took it at.
    fn price(&self, c: &Consumer) -> (u64, u64) {
        use pqtlsn_sol_consumer::layout as L;
        let d = self.data(&c.account);
        let u = |at: usize| u64::from_le_bytes(d[at..at + 8].try_into().unwrap());
        (u(L::PRICE_MICRO), u(L::PRICE_DATE))
    }

    /// `Settle` of `req`, the seat fee (if paid) and anything the prover is owed to `worker`, a
    /// token account of the world's owner; the rest back to `requester_token`.
    fn settle(&mut self, req: Address, seat: &Address, worker: Address, requester_token: Address) -> Result<u64, (u64, String)> {
        let ix = self.ix.settle(req, *seat, worker, requester_token, worker);
        self.send("Settle", &[ix])
    }

    /// A seat of the world's owner whose first key is `key`, attested: `CreateSeat` and its first
    /// registration in one transaction, with a quote of the TD `spec` describes (its collateral
    /// posted first, if not held).
    fn attested_seat(&mut self, key: &JortsKey, link: &[u8; 32], spec: &test_pki::Spec) -> Address {
        let (pk, owner) = (key.public_key(), self.owner.pubkey());
        let (quote, collateral) = self.quote(&pk, link, NEWEST_SLOT, spec);
        self.post_all(&quote, &collateral, &TEST_ROOT);
        let create = attest::SeatArg::Create { genesis: GENESIS, pk, height: 10, expiry: SEAT_EXPIRY };
        let (seat, ixs) = attest::register_seat(&self.ix, &owner, &create, &quote, link, b"seat.example:47910", NEWEST_SLOT, &TEST_ROOT).unwrap();
        self.send("CreateSeat+RegisterAttestedSeat", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
        seat
    }

    /// A fresh quote of the same TD registered for `seat` by the world's owner: a renewal.
    fn renew(&mut self, seat: &Address, key: &JortsKey, link: &[u8; 32], spec: &test_pki::Spec) -> Result<u64, (u64, String)> {
        let (quote, _) = self.quote(&key.public_key(), link, NEWEST_SLOT, spec);
        let ixs = self.register(&self.owner.pubkey(), seat, &quote, link, b"seat.example:47910", NEWEST_SLOT);
        self.send("RegisterAttestedSeat (renewal)", &ixs)
    }

    /// [`st::ATTESTED_UNTIL`] of the seat account at `seat`.
    fn attested_until(&self, seat: &Address) -> u32 {
        u32::from_le_bytes(self.data(seat)[st::ATTESTED_UNTIL..st::ATTESTED_UNTIL + 4].try_into().unwrap())
    }

    /// What [`wa::attested_answer`] reads of `req`, as a consumer under the test root would: the
    /// image of the appraisal `Commit` copied into it.
    fn attested_answer(&self, req: &Address) -> Option<[u8; 32]> {
        wa::attested_answer(&self.data(req), &wa::TEST_ROOT).map(|a| *a.image)
    }
}

/// `r` is the program's refusal `Custom(code)`.
#[track_caller]
fn assert_custom(r: Result<u64, (u64, String)>, code: u32, why: &str) {
    let (_, logs) = r.expect_err(why);
    assert!(logs.contains(&format!("Custom({code})")), "{why}: expected Custom({code}): {logs}");
}

/// The rotation of `seat` from `key` (at epoch 0) to `to`, signed by `key`'s `leaf`.
fn rotation(w: &W, seat: &Address, key: &JortsKey, leaf: u32, to: &[u8; 40]) -> Instruction {
    let r = pqtlsn_sol_wire::ix::Rotation {
        program_id: w.program,
        seat: *seat,
        epoch: 0,
        new_pk_seed: to[..20].try_into().unwrap(),
        new_pk_root: to[20..].try_into().unwrap(),
        new_expiry: SEAT_EXPIRY + 5,
    };
    let sig = key.sign(leaf, &r.digest(&Keccak256), &[1; 20]).unwrap();
    w.ix.rotate_seat_root(w.owner.pubkey(), *seat, to, SEAT_EXPIRY + 5, &sig)
}

const NOT_FRESH: &str = "a seat that rotated or endorsed a commitment is not attested afterwards";

/// A seat is attested only if it never rotated and no commitment took its endorsement. The first
/// case is the forgery
/// the read-time check took before this rule (it passed against main at 161f293): a host boots an
/// honest TD and never registers it, creates a seat of its own key naming the TD's link key,
/// lands an answer of its own making endorsed by its key, rotates the seat to the TD's key and
/// registers the TD's quote for it, which binds the key and the link key but not the seat. The
/// record would say the honest measurement for a seat whose earlier answer no TD signed.
#[test]
fn test_pki_a_seat_that_released_or_rotated_is_not_attested_afterwards() {
    let (mut w, spec) = test_world();
    let (image, platform) = measured(&spec);
    let c = w.consumer(&[image], &[platform]);
    let owner = w.owner.pubkey();
    // The TD's key, its link key, and a quote it printed; Intel's collateral, which anyone posts.
    let (k1, link) = (td_key().public_key(), [0x1c; 32]);
    let (quote, collateral) = w.quote(&k1, &link, NEWEST_SLOT, &spec);
    w.post_all(&quote, &collateral, &TEST_ROOT);
    // The host's seat: its own key, the TD's link key hash. An answer endorsed by its key.
    let seat = w.seat(&host_key().public_key(), &link);
    let (req, s) = w.committed(&c, 1, &seat, host_key(), 3);
    w.release(req, &seat, &s).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.open(req);
    assert_eq!(w.data(&req)[rq::STATE], rq::FULFILLED);
    // Endorsed, not rotated: a quote of the seat's own key (any TD can make one) is refused.
    let (own, _) = w.quote(&host_key().public_key(), &link, NEWEST_SLOT, &spec);
    let ixs = w.register(&owner, &seat, &own, &link, b"", NEWEST_SLOT);
    assert_refused(w.send("Register (a seat that released)", &ixs), NOT_FRESH);
    // It rotates to the TD's key, signed by the host's, and registers the TD's quote: refused.
    let rotate = rotation(&w, &seat, host_key(), 5, &k1);
    w.send("RotateSeatRoot", &[rotate]).unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(w.data(&seat)[st::PK_SEED..st::PK_SEED + 40], k1);
    let ixs = w.register(&owner, &seat, &quote, &link, b"", NEWEST_SLOT);
    assert_refused(w.send("Register (the TD's quote, for a seat rotated to its key)", &ixs), NOT_FRESH);
    assert!(w.attestation(&seat).is_empty() && w.attested_until(&seat) == 0);
    assert_eq!(w.attested_answer(&req), None);
    assert_custom(w.use_attested(&c, 1), 10, "the answer the host signed is not an attested one");
    // Rotated, never endorsing a commitment: refused all the same (the key the quote binds is
    // not the one the seat was created with).
    let other = w.seat(&other_key().public_key(), &link);
    let rotate = rotation(&w, &other, other_key(), 5, &[0x33; 40]);
    w.send("RotateSeatRoot", &[rotate]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let (q, _) = w.quote(&[0x33; 40], &link, NEWEST_SLOT, &spec);
    let ixs = w.register(&owner, &other, &q, &link, b"", NEWEST_SLOT);
    assert_refused(w.send("Register (a seat that rotated)", &ixs), NOT_FRESH);
    w.print();
}

/// An attested seat keeps its key: `RotateSeatRoot` refuses it, while its registration counts
/// and after it lapsed.
#[test]
fn test_pki_an_attested_seat_never_rotates() {
    let (mut w, spec) = test_world();
    let link = [0x1c; 32];
    let seat = w.attested_seat(td_key(), &link, &spec);
    assert_eq!(i64::from(w.attested_until(&seat)), w.now() + 2 * DAY);
    let to = host_key().public_key();
    let rotate = rotation(&w, &seat, td_key(), 5, &to);
    assert_custom(w.send("RotateSeatRoot (attested)", std::slice::from_ref(&rotate)), 32, "an attested seat rotated");
    w.set_clock(SLOT, w.now() + 3 * DAY);
    assert_custom(w.send("RotateSeatRoot (attested, lapsed)", &[rotate]), 32, "a lapsed attested seat rotated");
    assert_eq!(w.data(&seat)[st::PK_SEED..st::PK_SEED + 40], td_key().public_key());
}

/// Coordinator (a): an attested seat's registration is read at `Commit`, never at `Release`. A
/// request committed while the registration counts is released after it lapsed (a host that
/// withholds renewals cannot leave the seat unable to release inside its window), the seat is paid, and the
/// answer is attested by the record (the endorsement was taken while a registration counted). A
/// `Commit` once the registration lapsed, for a request asked while it counted (a request listing
/// a lapsed seat is refused at `CreateRequest`, tested in the program's attribution tests), is
/// refused (`ATTESTATION_LAPSED`) and moves nothing; a fresh quote registered, the seat is
/// committed with again. A seat that was never attested is
/// held to no time.
#[test]
fn test_pki_a_lapsed_attested_seat_releases_what_it_endorsed_and_takes_no_new_commitment() {
    let (mut w, spec) = test_world();
    let (m, platform) = measured(&spec);
    let c = w.consumer(&[m], &[platform]);
    let link = [0x1c; 32];
    let seat = w.attested_seat(td_key(), &link, &spec);
    let registered = w.now();
    let worker = unique();
    w.put(worker, token::account(&test_mint(), &w.owner.pubkey(), 10 * SEAT_FEE));

    // A request committed while the registration counts, its endorsement on leaf 1.
    let (req, s) = w.committed(&c, 1, &seat, td_key(), 1);
    let mut leaves = [0u8; 128];
    leaves[0] = 1 << 1;
    assert_eq!(w.data(&seat)[st::LEAVES..], leaves, "the commitment took the endorsement's leaf");
    // A second request, asked while the registration counts and not yet committed.
    let req2 = w.ask(&c, 2, &seat);
    let s2 = w.session(req2, &seat, [0x64; 32]);

    // The registration lapses (the last second counts, the next does not) before the release.
    w.set_clock(SLOT, registered + 2 * DAY + 1);
    let (funds, earned) = (w.balance(&c.token), w.balance(&worker));
    let bond = rq::bond(&w.data(&req)).unwrap();
    assert_ne!(bond, 0, "a checked pool request holds the prover's bond");
    w.release(req, &seat, &s).unwrap_or_else(|(_, e)| panic!("a release of a commitment taken in time: {e}"));
    w.open(req);
    assert_eq!(w.data(&req)[rq::STATE], rq::FULFILLED);
    assert_eq!(w.attested_answer(&req), Some(m), "attested: the endorsement was taken while the registration counted");
    // The seat is paid for it: the world's owner is the seat's owner and the prover (`worker` is
    // its account in both roles), so the worker gets both fees and the bond.
    w.settle(req, &seat, worker, c.token).unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(w.balance(&worker), earned + PROVER_FEE + SEAT_FEE + bond, "the seat paid after the lapse");
    assert_eq!(funds, w.balance(&c.token), "nothing back with the requester");

    // A commitment after the lapse is refused, and moves nothing.
    assert_custom(w.try_commit(req2, &seat, &s2, td_key(), 2).map(|()| 0), 33, "a Commit after the registration lapsed");
    assert_eq!(w.data(&req2)[rq::STATE], rq::OPEN);
    assert_eq!(w.data(&seat)[st::LEAVES..], leaves, "the refused Commit took no leaf");

    // A fresh quote registered, the seat is committed with and releases again.
    w.renew(&seat, td_key(), &link, &spec).unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(i64::from(w.attested_until(&seat)), registered + 4 * DAY + 1);
    let (req3, s3) = w.committed(&c, 3, &seat, td_key(), 3);
    w.release(req3, &seat, &s3).unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(w.attested_answer(&req3), Some(m));

    // A seat that was never attested releases long after, as before, and its answer is no
    // attested one.
    let plain = w.seat(&host_key().public_key(), &link);
    let (req4, s4) = w.committed(&c, 4, &plain, host_key(), 3);
    w.set_clock(SLOT, registered + 30 * DAY);
    w.release(req4, &plain, &s4).unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!((w.data(&req4)[rq::STATE], w.attested_until(&plain)), (rq::RELEASED, 0));
    assert_eq!(w.attested_answer(&req4), None);
    w.open(req4);
    assert_custom(w.use_attested(&c, 4), 10, "a plain seat's answer is not taken by measurement");
    w.print();
}

/// An answer accepted by measurement stays accepted whatever becomes of its seat and its seat's
/// record. Right after the release the seat's owner ends its key (`ExpireSeat`), or in a second run
/// closes the seat. While the seat was live nobody could close its record; now a stranger does
/// (`CloseAttestation`, no signature), the record's rent going to the payer it names (the owner)
/// and to no other account; the record is never made again, nor renewed. Five days pass, and the
/// registration with them; the consumer takes the answer all the same, from the request alone.
/// What refuses a past answer is the consumer's own policy: with the image dropped the answer is
/// not taken, and with it listed again it is.
#[test]
fn test_pki_an_attested_answer_outlives_its_seat_and_its_record() {
    for close in [false, true] {
        let (mut w, spec) = test_world();
        let (m, platform) = measured(&spec);
        let c = w.consumer(&[m], &[platform]);
        let link = [0x1c; 32];
        let seat = w.attested_seat(td_key(), &link, &spec);
        let (ix, owner, program) = (w.ix, w.owner.pubkey(), w.program);
        let record = attest::attestation_address(&program, &seat);
        let key_record = ix.pdas.key(&td_key().public_key());
        let stranger = w.stranger();
        assert_custom(
            w.send_as("CloseAttestation (a live seat)", &[attest::close_attestation(&program, &seat, &owner)], &stranger),
            13,
            "a live seat's record",
        );
        let (req, s) = w.committed(&c, 1, &seat, td_key(), 1);
        w.release(req, &seat, &s).unwrap_or_else(|(_, e)| panic!("{e}"));
        w.open(req);
        assert_eq!(w.data(&req)[rq::STATE], rq::FULFILLED);

        if close {
            w.send("CloseSeat", &[ix.close_seat(owner, seat)]).unwrap_or_else(|(_, e)| panic!("{e}"));
            assert!(w.data(&seat).is_empty(), "the account is gone: CloseSeat closes it");
        } else {
            w.send("ExpireSeat", &[ix.expire_seat(owner, seat)]).unwrap_or_else(|(_, e)| panic!("{e}"));
            assert_eq!(u64::from_le_bytes(w.data(&seat)[st::EXPIRY..st::EXPIRY + 8].try_into().unwrap()), SLOT - 1, "its key is dead");
        }
        // Only to the payer the record names.
        let r = w.send_as("CloseAttestation (another payer)", &[attest::close_attestation(&program, &seat, &stranger.pubkey())], &stranger);
        assert!(r.is_err() && w.svm.get_account(&record).is_some(), "rent to another account: refused");
        let (rent, before) = (w.svm.get_balance(&record).unwrap(), w.svm.get_balance(&owner).unwrap());
        assert_eq!(rent, w.svm.minimum_balance_for_rent_exemption(at::LEN));
        let cu = w
            .send_as("CloseAttestation (a stranger)", &[attest::close_attestation(&program, &seat, &owner)], &stranger)
            .unwrap_or_else(|(_, e)| panic!("{e}"));
        assert!(w.data(&record).is_empty() && w.svm.get_balance(&record).unwrap_or(0) == 0, "the record is closed");
        assert_eq!(w.svm.get_balance(&owner).unwrap(), before + rent, "its rent is the owner's again, who paid no fee");
        let kept = w.svm.get_balance(&key_record).unwrap();
        assert_eq!(kept, w.svm.minimum_balance_for_rent_exemption(pqtlsn_sol_wire::account::key::LEN), "the key record stays");
        println!(
            "MEASURE CloseAttestation ({}): {cu} CU; {rent} lamports back, {kept} stay (the key record)",
            if close { "closed seat" } else { "expired seat" }
        );

        // Nothing makes it again: a registration (the owner's, with a fresh quote of the same TD)
        // needs a live seat, and a renewal the record too.
        let (fresh, _) = w.quote(&td_key().public_key(), &link, NEWEST_SLOT, &spec);
        let ixs = w.register(&owner, &seat, &fresh, &link, b"seat.example:47910", NEWEST_SLOT);
        let r = w.send("RegisterAttestedSeat (after the record closed)", &ixs);
        if close {
            assert!(r.is_err(), "no seat account");
        } else {
            assert_custom(r, 19, "an expired seat registers nothing");
        }
        assert!(w.data(&record).is_empty(), "the record is not made again");

        w.set_clock(SLOT + 1_000, w.now() + 5 * DAY);
        w.set_policy(&c, &[[0xee; 32]], &[platform], true).unwrap_or_else(|(_, e)| panic!("{e}"));
        assert_custom(w.use_attested(&c, 1), 13, "an image the consumer no longer lists");
        w.set_policy(&c, &[m], &[[0xef; 32]], true).unwrap_or_else(|(_, e)| panic!("{e}"));
        assert_custom(w.use_attested(&c, 1), 14, "a listed image on a platform the consumer does not list");
        w.set_policy(&c, &[m], &[platform], true).unwrap_or_else(|(_, e)| panic!("{e}"));
        w.use_attested(&c, 1).unwrap_or_else(|(_, e)| panic!("{e}"));
        assert_eq!(w.price(&c), (42_100, ANSWER_DATE as u64));
        w.print();
    }
}

/// `Commit` copies the serving seat's appraisal into the request, byte for byte, and the copy is
/// the one the commitment was taken under: a renewal that improves the record afterwards (Intel's
/// next evaluation) leaves the copy as it was, and the next `Commit` copies the improved one. A seat
/// that is not attested leaves the request's appraisal zero, and its answer has none. `Commit` takes
/// only the seat's own record: another seat's record, at another address, is refused.
#[test]
fn test_pki_commit_copies_the_appraisal_it_was_taken_under() {
    let (mut w, spec) = test_world();
    let (m, platform) = measured(&spec);
    let c = w.consumer(&[m], &[platform]);
    let link = [0x1c; 32];
    let seat = w.attested_seat(td_key(), &link, &spec);
    let registered = w.now();
    let copy = |w: &W, req: &Address| w.data(req)[rq::APPRAISAL..rq::APPRAISAL + ap::LEN].to_vec();
    let record_appraisal = |w: &W| w.attestation(&seat)[at::APPRAISAL..].to_vec();
    let (req1, s1) = w.committed(&c, 1, &seat, td_key(), 1);
    let first = record_appraisal(&w);
    assert_eq!(copy(&w, &req1), first, "Commit copied the record's appraisal");
    assert_eq!(w.attested_answer(&req1), None, "committed, not yet released");

    // A day later, Intel's next evaluation: the same TD renews under it, and its record says so.
    let next = test_pki::Spec { eval: spec.eval + 1, issued: spec.issued + DAY + 3_600, ..spec.clone() };
    w.set_clock(SLOT + 1, registered + DAY);
    let (q, col) = w.quote(&td_key().public_key(), &link, NEWEST_SLOT, &next);
    w.post_all(&q, &col, &TEST_ROOT);
    w.renew(&seat, td_key(), &link, &next).unwrap_or_else(|(_, e)| panic!("{e}"));
    let better = record_appraisal(&w);
    assert_ne!(better, first);
    assert_eq!(copy(&w, &req1), first, "the copy is the appraisal the commitment was taken under");

    w.release(req1, &seat, &s1).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.open(req1);
    let d1 = w.data(&req1);
    let a = wa::attested_answer(&d1, &wa::TEST_ROOT).expect("released by an attested seat");
    assert_eq!((*a.image, *a.platform, a.tcb_eval, a.unix), (m, platform, spec.eval, registered));
    let (req2, _) = w.committed(&c, 2, &seat, td_key(), 2);
    assert_eq!(copy(&w, &req2), better, "the next Commit copies the improved appraisal");
    assert_eq!(u32::from_le_bytes(better[ap::TCB_EVAL..ap::TCB_EVAL + 4].try_into().unwrap()), spec.eval + 1);

    // A seat that is not attested: the request's appraisal stays zero, whatever account stands in
    // for the record.
    let plain = w.seat(&host_key().public_key(), &link);
    let (req3, s3) = w.committed(&c, 3, &plain, host_key(), 3);
    assert!(copy(&w, &req3).iter().all(|&b| b == 0));
    w.release(req3, &plain, &s3).unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(w.attested_answer(&req3), None);

    // An attested seat's Commit naming another seat's record is refused.
    let other = w.attested_seat(other_key(), &[0x2c; 32], &spec);
    let req4 = w.ask(&c, 4, &seat);
    let s4 = w.session(req4, &seat, [0x44; 32]);
    let wrong = attest::attestation_address(&w.program, &other);
    let r = w.try_commit_with_record(req4, &seat, &s4, td_key(), 4, wrong);
    assert!(r.is_err() && w.data(&req4)[rq::STATE] == rq::OPEN, "another seat's record: refused");
    w.print();
}

// --- The watchtower takes an attested seat nobody listed ------------------------------------------

/// The registry sentry and the lockfile attestation built for the test-root program id
/// (`.github/workflows/ci.yml`, the attest-test builds), loaded at ids of their own.
const SENTRY_ID: Address = [0x5e; 32];
const LOCKFILE_ID: Address = [0x1f; 32];
const CRATES_IO: &[u8] = b"crates.io";
/// The `.crate` checksum of the reading.
const SUM: [u8; 32] = [0xc3; 32];

/// crates.io's answer for serde 1.0.215, dated as [`answer`] is.
fn crates_io_answer() -> Vec<u8> {
    let body = format!(
        "{{\"version\":{{\"crate\":\"serde\",\"num\":\"1.0.215\",\"checksum\":\"{}\",\"created_at\":\"2024-11-11T21:04:04.377510Z\",\"yanked\":false}}}}",
        pqtlsn_crypto::hex(&SUM)
    );
    format!(
        "HTTP/1.1 200 OK\r\nDate: Mon, 16 Jun 2025 15:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The goal, on the real base program: a TD seat that nobody ever listed by address registers its
/// quote, a requester asks it for crates.io's serde 1.0.215 (proving itself), the seat endorses
/// and releases, and the reading is FULFILLED. The registry sentry, whose terms list only the
/// measurement, records it with the seat's appraisal; a lockfile attestation that lists only the
/// measurement counts it and pays its bounty to the requester; `Settle` pays the seat's owner its
/// fee. No account anywhere names the seat before it answered.
#[test]
fn test_pki_a_seat_nobody_listed_serves_the_watchtower_by_its_measurement_and_is_paid() {
    use pqtlsn_lockfile_attestation as la;
    use pqtlsn_registry_sentry as rs;
    use pqtlsn_sol_client::lockfile::{self as lf, AttIx, Entry, Lock};
    use pqtlsn_sol_client::sentry::{Lists, SentryIx};
    let (mut w, spec) = test_world();
    let (m, platform) = measured(&spec);
    let me = w.owner.pubkey();
    let mint = w.ix.mint;
    w.put(mint, token::mint(&mint, 10_000_000_000));
    w.put(w.ix.builder_token(), token::associated_account(&mint, &w.ix.builder, 0));
    for (id, var, file) in [
        (SENTRY_ID, "SOL_PQTLSN_SENTRY_SO", "pqtlsn_registry_sentry_attest_test.so"),
        (LOCKFILE_ID, "SOL_PQTLSN_LOCKFILE_SO", "pqtlsn_lockfile_attestation_attest_test.so"),
    ] {
        w.svm
            .add_program_from_file(id, so(var, file))
            .unwrap_or_else(|e| panic!("{file}: {e:?} (the attest-test build of .github/workflows/ci.yml)"));
    }
    // The sentry: crates.io under one pinned key; seats by measurement only, no seat named.
    let six = SentryIx { program: SENTRY_ID };
    let lists = Lists {
        images: vec![m],
        platforms: vec![platform],
        floors: pqtlsn_sol_wire::accept::Floors { max_status: 1, ..Default::default() },
        ..Lists::default()
    };
    let terms = pqtlsn_sol_client::sentry::terms(3_600, &[SPKI], &lists).unwrap();
    w.send("sentry Init", &[six.init(me, rs::SOURCE_CRATES_IO, CRATES_IO, &terms)]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let sentry = six.sentry(&me);

    // A TD seat registers itself. Nobody lists it.
    let seat = w.attested_seat(td_key(), &[0x1c; 32], &spec);

    // A requester proving itself asks it: crates.io's serde 1.0.215, the sentry's template and queries.
    let requester_token = unique();
    w.put(requester_token, token::account(&mint, &me, 10 * SEAT_FEE));
    let template = rs::template_digest(&Keccak256, rs::SOURCE_CRATES_IO, CRATES_IO, b"serde", b"1.0.215").unwrap();
    let query = rs::queries(rs::SOURCE_CRATES_IO).unwrap().concat();
    let slot = w.svm.get_sysvar::<solana_clock::Clock>().slot;
    let c = pqtlsn_sol_wire::ix::CreateRequest {
        nonce: 7,
        prover_fee: 0,
        seat_fee: SEAT_FEE,
        deadline_slot: slot + DEADLINE_IN,
        mode: rq::MODE_SELF,
        prover_pay: rq::PAY_ON_ANSWER,
        check: 0,
        engines: rq::ENGINES_ANY,
        answer: 0,
        suite: pqtlsn_sol_wire::account::request::SUITE_CHACHA20_POLY1305,
        recipient: [0; 32],
        n_requests: 1,
        max_response_records: 0,
        max_response_bytes: 0,
        provers: &[],
        spki_sha256: SPKI,
        server_name: CRATES_IO,
        template,
        url: b"https://crates.io/api/v1/crates/serde/1.0.215",
        query: &query,
    };
    w.send("CreateRequest", &[w.ix.create_request(me, me, requester_token, &[seat], &c)]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let req = w.ix.pdas.request(&me, 7);
    let sats = [0x77; 32];
    let ctx = canned::Context {
        program_id: w.program,
        genesis: GENESIS,
        request_account: req,
        submitter: me,
        seat,
        server_id: pqtlsn_wire::digest::server_id(&Keccak256, CRATES_IO, &SPKI).unwrap(),
        template,
        time_unix: w.now() as u64,
    };
    let s = canned::session(&ctx, sats, sats, canned::records(&canned::Spec::new(&crates_io_answer()), &sats));
    w.commit(req, &seat, &s, td_key(), 1);
    w.release(req, &seat, &s).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.open(req);
    assert_eq!(w.data(&req)[rq::STATE], rq::FULFILLED);

    // The sentry records it: the seat is accepted by its measurement, its appraisal kept.
    w.send("sentry Track", &[six.track(me, sentry, "serde", "1.0.215")]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let art = six.artifact(&sentry, "serde", "1.0.215");
    w.send("sentry Record", &[six.record(me, sentry, art, req, &pqtlsn_sol_client::sentry::At::of_single(&w.program, &req, &w.data(&req)).unwrap())])
        .unwrap_or_else(|(_, e)| panic!("{e}"));
    let got = rs::History::read(&w.data(&art)).unwrap().first;
    assert_eq!((got.seat, got.checksum, got.appraisal.map(|a| a.image)), (seat, SUM, Some(m)));

    // A lockfile attestation listing only the measurement counts it; its bounty goes to the requester.
    let aix = AttIx { program: LOCKFILE_ID, mint };
    let lock = Lock {
        root: "my-program".into(),
        entries: vec![Entry { krate: "serde".into(), version: "1.0.215".into(), checksum: SUM }],
        ..Lock::default()
    };
    let att = Keypair::new();
    let len = AttIx::account_len(&lock, 1, &lists).unwrap();
    let mut alloc = vec![0u8; 4];
    alloc.extend(w.svm.minimum_balance_for_rent_exemption(len).to_le_bytes());
    alloc.extend((len as u64).to_le_bytes());
    alloc.extend(LOCKFILE_ID);
    let create_account = Instruction {
        program: pqtlsn_sol_client::SYSTEM,
        accounts: vec![AccountMeta::writable_signer(me), AccountMeta::writable_signer(att.pubkey())],
        data: alloc,
    };
    let lt = lf::Terms { subject: SENTRY_ID, quorum: 1, lists: &lists, bounty: 1_000, deadline_slots: 5_000, watch: lf::Watch::default() };
    let create = aix.create(me, att.pubkey(), sentry, program_data(&SENTRY_ID), None, &lt, &lock).unwrap();
    let owner = w.owner.insecure_clone();
    w.send_signed("lockfile Create", &[create_account, create], &[&owner, &att]).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.send("lockfile Post", &[aix.post(me, att.pubkey(), &lock.post_batches(900)[0])]).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.send("lockfile Seal", &[aix.seal(me, att.pubkey(), requester_token)]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let before = w.balance(&requester_token);
    w.send(
        "lockfile Fill",
        &[aix.fill(
            att.pubkey(),
            sentry,
            req,
            requester_token,
            0,
            &pqtlsn_sol_client::sentry::At::of_single(&w.program, &req, &w.data(&req)).unwrap(),
        )],
    )
    .unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(w.balance(&requester_token), before + 1_000, "the reading's requester is paid its bounty");
    let d = w.data(&att.pubkey());
    let v = la::View::new(&d).unwrap();
    // Counted as its machine: the SHA-256 of the PPID the test PKI's PCK certificate names.
    let machine = pqtlsn_crypto::sha2::sha256(&[9u8; 16]);
    assert_eq!((v.state(), v.entry(0).unwrap().counted), (la::COMPLETE, &machine[..]));

    // The seat's owner is paid its fee.
    let earned = unique();
    w.put(earned, token::account(&mint, &me, 0));
    w.settle(req, &seat, earned, requester_token).unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(w.balance(&earned), SEAT_FEE, "the attested seat, named by nobody, is paid as itself");
    w.print();
}

/// A keeper with no prover of its own, under lists that name one: the sentry and a lockfile
/// attestation accept seats by measurement and one prover. The keeper makes a pool request naming
/// that prover (`pqtlsn_sol_client::sentry::proving` chooses it), listing a TD seat nobody named;
/// the prover commits it (its session with the seat), the seat releases, and the reading is
/// FULFILLED with the prover as its submitter. The sentry records it, the attestation counts it and
/// pays the keeper its bounty, and `Settle` pays the prover its fee and the seat's owner its own:
/// three parties, three payments. The keeper proving a reading itself (not a listed prover) is
/// refused at the sentry.
#[test]
fn test_pki_a_keeper_with_no_prover_names_a_listed_one_and_all_three_are_paid() {
    use pqtlsn_lockfile_attestation as la;
    use pqtlsn_registry_sentry as rs;
    use pqtlsn_sol_client::lockfile::{self as lf, AttIx, Entry, Lock};
    use pqtlsn_sol_client::sentry::{proving, Lists, Proving, SentryIx};
    let (mut w, spec) = test_world();
    let (m, platform) = measured(&spec);
    let admin = w.owner.pubkey();
    let mint = w.ix.mint;
    w.put(mint, token::mint(&mint, 10_000_000_000));
    w.put(w.ix.builder_token(), token::associated_account(&mint, &w.ix.builder, 0));
    for (id, var, file) in [
        (SENTRY_ID, "SOL_PQTLSN_SENTRY_SO", "pqtlsn_registry_sentry_attest_test.so"),
        (LOCKFILE_ID, "SOL_PQTLSN_LOCKFILE_SO", "pqtlsn_lockfile_attestation_attest_test.so"),
    ] {
        w.svm
            .add_program_from_file(id, so(var, file))
            .unwrap_or_else(|e| panic!("{file}: {e:?} (the attest-test build of .github/workflows/ci.yml)"));
    }
    let (keeper, prover) = (w.stranger(), w.stranger());
    let (k, p) = (keeper.pubkey(), prover.pubkey());
    let lists = Lists {
        images: vec![m],
        platforms: vec![platform],
        floors: pqtlsn_sol_wire::accept::Floors { max_status: 1, ..Default::default() },
        provers: vec![p],
        ..Lists::default()
    };
    let six = SentryIx { program: SENTRY_ID };
    let terms = pqtlsn_sol_client::sentry::terms(3_600, &[SPKI], &lists).unwrap();
    w.send("sentry Init", &[six.init(admin, rs::SOURCE_CRATES_IO, CRATES_IO, &terms)]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let sentry = six.sentry(&admin);
    let seat = w.attested_seat(td_key(), &[0x1c; 32], &spec);

    // The attestation: the sentry's lists, its bounty paid to the reading's requester.
    let aix = AttIx { program: LOCKFILE_ID, mint };
    let lock = Lock {
        root: "my-program".into(),
        entries: vec![Entry { krate: "serde".into(), version: "1.0.215".into(), checksum: SUM }],
        ..Lock::default()
    };
    let att = Keypair::new();
    let len = AttIx::account_len(&lock, 1, &lists).unwrap();
    let mut alloc = vec![0u8; 4];
    alloc.extend(w.svm.minimum_balance_for_rent_exemption(len).to_le_bytes());
    alloc.extend((len as u64).to_le_bytes());
    alloc.extend(LOCKFILE_ID);
    let create_account = Instruction {
        program: pqtlsn_sol_client::SYSTEM,
        accounts: vec![AccountMeta::writable_signer(admin), AccountMeta::writable_signer(att.pubkey())],
        data: alloc,
    };
    let lt = lf::Terms { subject: SENTRY_ID, quorum: 1, lists: &lists, bounty: 1_000, deadline_slots: 5_000, watch: lf::Watch::default() };
    let create = aix.create(admin, att.pubkey(), sentry, program_data(&SENTRY_ID), None, &lt, &lock).unwrap();
    let owner = w.owner.insecure_clone();
    w.send_signed("lockfile Create", &[create_account, create], &[&owner, &att]).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.send("lockfile Post", &[aix.post(admin, att.pubkey(), &lock.post_batches(900)[0])]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let funds = unique();
    w.put(funds, token::account(&mint, &admin, 1_000_000));
    w.send("lockfile Seal", &[aix.seal(admin, att.pubkey(), funds)]).unwrap_or_else(|(_, e)| panic!("{e}"));

    // The keeper is not a listed prover: it lists the one both lists accept.
    let (sentry_lists, att_data) = (lists.flat(), w.data(&att.pubkey()));
    let who = proving(&k, &[la::View::new(&att_data).unwrap().accept(), sentry_lists.accept()], &|_: &[u8; 32]| None).unwrap();
    assert_eq!(who, Proving::Listed(vec![p]));

    // Its pool request: the sentry's template in the request's template buffer, the TD seat listed,
    // the prover named; nothing checked, so no bond.
    let keeper_token = unique();
    w.put(keeper_token, token::account(&mint, &k, 10 * (PROVER_FEE + 2 * SEAT_FEE)));
    let mut tpl = [0u8; rs::MAX_REQUEST + 8];
    let n = rs::encoded_template(rs::SOURCE_CRATES_IO, CRATES_IO, b"serde", b"1.0.215", &mut tpl).unwrap();
    let template = pqtlsn_wire::digest::template_digest(&Keccak256, &tpl[..n]);
    let query = rs::queries(rs::SOURCE_CRATES_IO).unwrap().concat();
    let slot = w.svm.get_sysvar::<solana_clock::Clock>().slot;
    let c = pqtlsn_sol_wire::ix::CreateRequest {
        nonce: 9,
        prover_fee: PROVER_FEE,
        seat_fee: SEAT_FEE,
        deadline_slot: slot + DEADLINE_IN,
        mode: rq::MODE_POOL,
        prover_pay: rq::PAY_ON_ANSWER,
        check: 0,
        engines: rq::ENGINES_AUTHENTICATED_ONLY,
        answer: 0,
        suite: pqtlsn_sol_wire::account::request::SUITE_CHACHA20_POLY1305,
        recipient: [0; 32],
        n_requests: 1,
        max_response_records: 0,
        max_response_bytes: 0,
        provers: &[p],
        spki_sha256: SPKI,
        server_name: CRATES_IO,
        template,
        url: b"https://crates.io/api/v1/crates/serde/1.0.215",
        query: &query,
    };
    let req = w.ix.pdas.request(&k, 9);
    let rent = w.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + n);
    let blockhash = w.svm.latest_blockhash();
    let plan =
        w.ix.template_upload(k, k, req, &tpl[..n], rent, vec![], w.ix.create_request(k, k, keeper_token, &[seat], &c), |ixs| {
            v1_tx(ixs, &[&keeper], blockhash).is_ok()
        })
        .unwrap();
    for tx in plan {
        w.send_as("keeper's pool request", &tx, &keeper).unwrap_or_else(|(_, e)| panic!("{e}"));
    }

    // The named prover answers it: its session with the seat, its commitment; the seat releases.
    let (program, now) = (w.program, w.now() as u64);
    let session = |submitter: Address, req: Address, sats: [u8; 32]| {
        let ctx = canned::Context {
            program_id: program,
            genesis: GENESIS,
            request_account: req,
            submitter,
            seat,
            server_id: pqtlsn_wire::digest::server_id(&Keccak256, CRATES_IO, &SPKI).unwrap(),
            template,
            time_unix: now,
        };
        canned::session(&ctx, sats, sats, canned::records(&canned::Spec::new(&crates_io_answer()), &sats))
    };
    let s = session(p, req, [0x78; 32]);
    w.try_commit_as(&prover, req, &seat, &s, td_key(), 1).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.release(req, &seat, &s).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.open(req);
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], &d[rq::SUBMITTER..rq::SUBMITTER + 32], &d[rq::REQUESTER..rq::REQUESTER + 32]), (rq::FULFILLED, &p[..], &k[..]));

    // The sentry records it: the seat by its measurement, the prover listed.
    w.send_as("sentry Track", &[six.track(k, sentry, "serde", "1.0.215")], &keeper).unwrap_or_else(|(_, e)| panic!("{e}"));
    let art = six.artifact(&sentry, "serde", "1.0.215");
    w.send_as(
        "sentry Record",
        &[six.record(k, sentry, art, req, &pqtlsn_sol_client::sentry::At::of_single(&w.program, &req, &w.data(&req)).unwrap())],
        &keeper,
    )
    .unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(rs::History::read(&w.data(&art)).unwrap().first.submitter, p);

    // The attestation counts it from the open request and pays the keeper, its requester, its bounty.
    let before = w.balance(&keeper_token);
    w.send(
        "lockfile Fill",
        &[aix.fill(att.pubkey(), sentry, req, keeper_token, 0, &pqtlsn_sol_client::sentry::At::of_single(&w.program, &req, &w.data(&req)).unwrap())],
    )
    .unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!(w.balance(&keeper_token), before + 1_000, "the keeper is paid its bounty");
    let v_data = w.data(&att.pubkey());
    assert_eq!(la::View::new(&v_data).unwrap().state(), la::COMPLETE);

    // Settle: the prover its fee, the seat's owner its own.
    let (prover_token, owner_token) = (unique(), unique());
    w.put(prover_token, token::account(&mint, &p, 0));
    w.put(owner_token, token::account(&mint, &admin, 0));
    w.send("Settle", &[w.ix.settle(req, seat, prover_token, keeper_token, owner_token)]).unwrap_or_else(|(_, e)| panic!("{e}"));
    assert_eq!((w.balance(&prover_token), w.balance(&owner_token)), (PROVER_FEE, SEAT_FEE), "the prover and the seat, each its fee");

    // The keeper proving a reading itself is no listed prover: the sentry refuses it.
    let c2 = pqtlsn_sol_wire::ix::CreateRequest { nonce: 10, prover_fee: 0, mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, provers: &[], ..c };
    w.send_as("keeper's own request", &[w.ix.create_request(k, k, keeper_token, &[seat], &c2)], &keeper).unwrap_or_else(|(_, e)| panic!("{e}"));
    let req2 = w.ix.pdas.request(&k, 10);
    let s2 = session(k, req2, [0x79; 32]);
    w.try_commit_as(&keeper, req2, &seat, &s2, td_key(), 2).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.release(req2, &seat, &s2).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.open(req2);
    let r = w.send_as(
        "sentry Record (unlisted prover)",
        &[six.record(k, sentry, art, req2, &pqtlsn_sol_client::sentry::At::of_single(&w.program, &req2, &w.data(&req2)).unwrap())],
        &keeper,
    );
    assert_custom(r, rs::refuse::PROVER, "a reading proved by a key the sentry does not list");
    w.print();
}

/// `pqtlsn-sol measurements follow` against the programs (`pqtlsn_sol_client::releases`'s plans,
/// which `follow` sends): a release and a firmware roll (a new image and a new platform beside the
/// current ones) reach the example consumer's policy and the operator's sentry, one transaction
/// each, the rest of each kept, and the programs take them; a lockfile attestation, whose lists are
/// fixed at creation, is reported and not touched. Planned again, both are up to date; another key
/// than the consumer's upgrade authority changes nothing.
#[test]
fn test_pki_follow_keeps_the_consumer_and_the_sentry_and_reports_a_fixed_attestation() {
    use pqtlsn_lockfile_attestation as la;
    use pqtlsn_registry_sentry as rs;
    use pqtlsn_sol_client::consumer::ConsumerIx;
    use pqtlsn_sol_client::lockfile::{self as lf, AttIx, Entry, Lock};
    use pqtlsn_sol_client::releases::{plan_consumer, plan_fixed, plan_sentry};
    use pqtlsn_sol_client::sentry::{Lists, SentryIx};
    use pqtlsn_sol_consumer::attested_policy as P;
    let (mut w, spec) = test_world();
    let (old_image, old_platform) = measured(&spec);
    let (new_image, new_platform) = ([0xa1; 32], [0xb1; 32]);
    let me = w.owner.pubkey();
    let c = w.consumer(&[old_image], &[old_platform]);
    let mint = w.ix.mint;
    for (id, var, file) in [
        (SENTRY_ID, "SOL_PQTLSN_SENTRY_SO", "pqtlsn_registry_sentry_attest_test.so"),
        (LOCKFILE_ID, "SOL_PQTLSN_LOCKFILE_SO", "pqtlsn_lockfile_attestation_attest_test.so"),
    ] {
        w.svm
            .add_program_from_file(id, so(var, file))
            .unwrap_or_else(|e| panic!("{file}: {e:?} (the attest-test build of .github/workflows/ci.yml)"));
    }
    let floors = pqtlsn_sol_wire::accept::Floors { max_status: 1, min_tcb_eval: 17, min_tcb_date: 1_700_000_000 };
    let prover = [0x44; 32];
    let lists = Lists { seats: vec![[0x5e; 32]], images: vec![old_image], platforms: vec![old_platform], floors, provers: vec![prover] };
    let six = SentryIx { program: SENTRY_ID };
    let terms = pqtlsn_sol_client::sentry::terms(3_600, &[SPKI], &lists).unwrap();
    w.send("sentry Init", &[six.init(me, rs::SOURCE_CRATES_IO, CRATES_IO, &terms)]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let sentry = six.sentry(&me);
    // A lockfile attestation under the same lists: they are fixed at its Create.
    let aix = AttIx { program: LOCKFILE_ID, mint };
    let lock = Lock {
        root: "my-program".into(),
        entries: vec![Entry { krate: "serde".into(), version: "1.0.215".into(), checksum: SUM }],
        ..Lock::default()
    };
    let att = Keypair::new();
    let len = AttIx::account_len(&lock, 1, &lists).unwrap();
    let mut alloc = vec![0u8; 4];
    alloc.extend(w.svm.minimum_balance_for_rent_exemption(len).to_le_bytes());
    alloc.extend((len as u64).to_le_bytes());
    alloc.extend(LOCKFILE_ID);
    let create_account = Instruction {
        program: pqtlsn_sol_client::SYSTEM,
        accounts: vec![AccountMeta::writable_signer(me), AccountMeta::writable_signer(att.pubkey())],
        data: alloc,
    };
    let lt = lf::Terms { subject: SENTRY_ID, quorum: 1, lists: &lists, bounty: 1_000, deadline_slots: 5_000, watch: lf::Watch::default() };
    let create = aix.create(me, att.pubkey(), sentry, program_data(&SENTRY_ID), None, &lt, &lock).unwrap();
    let owner = w.owner.insecure_clone();
    w.send_signed("lockfile Create", &[create_account, create], &[&owner, &att]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let attestation = w.data(&att.pubkey());

    // The releases: the new image and platform first, then the current ones.
    let (images, platforms) = ([new_image, old_image], [new_platform, old_platform]);
    let cix = ConsumerIx { program: c.program, ix: w.ix };
    let pd = w.data(&program_data(&c.program));
    let other = Keypair::new().pubkey();
    let p = plan_consumer(&cix, &other, Some(&w.data(&c.policy)), Some(&pd), &images, &platforms);
    assert_eq!((p.state, p.ix.is_none()), ("skipped", true), "another key than the upgrade authority: {}", p.why);
    let p = plan_consumer(&cix, &me, Some(&w.data(&c.policy)), Some(&pd), &images, &platforms);
    assert_eq!(p.state, "change", "{}", p.why);
    let before = P::Policy::read(&w.data(&c.policy)).unwrap();
    w.send("consumer SetAttested (follow)", &[p.ix.unwrap()]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let after = P::Policy::read(&w.data(&c.policy)).unwrap();
    let (b, a) = (before.want(), after.want());
    assert_eq!((a.images, a.platforms), (&images[..], &platforms[..]), "the consumer takes the release and the roll");
    assert_eq!(pqtlsn_sol_consumer::attested::AttestWant { images: a.images, platforms: a.platforms, ..b }, a, "the rest of its policy kept");

    let p = plan_sentry(&six, &me, Some(&w.data(&sentry)), &images, &platforms).unwrap();
    assert_eq!(p.state, "change", "{}", p.why);
    w.send("sentry SetTerms (follow)", &[p.ix.unwrap()]).unwrap_or_else(|(_, e)| panic!("{e}"));
    let d = w.data(&sentry);
    let v = rs::SentryView::new(&d).unwrap();
    let got = Lists::of(&v.accept());
    assert_eq!((got.images.as_slice(), got.platforms.as_slice()), (&images[..], &platforms[..]), "the sentry takes them");
    assert_eq!(
        (got.seats, got.provers, got.floors, v.spkis(), v.max_age()),
        (lists.seats.clone(), lists.provers.clone(), floors, &SPKI[..], 3_600),
        "the rest of its terms kept"
    );

    let fixed = plan_fixed("lockfile attestation", att.pubkey(), &la::View::new(&attestation).unwrap().accept(), &images, &platforms).unwrap();
    assert_eq!((fixed.state, fixed.ix.is_none()), ("fixed", true), "{}", fixed.why);
    assert!(fixed.why.contains("1 released image(s) and 1 platform(s)"), "{}", fixed.why);
    assert_eq!(w.data(&att.pubkey()), attestation, "a fixed list is never touched");

    // Planned again: nothing to send.
    let pd = w.data(&program_data(&c.program));
    assert_eq!(plan_consumer(&cix, &me, Some(&w.data(&c.policy)), Some(&pd), &images, &platforms).state, "up to date");
    assert_eq!(plan_sentry(&six, &me, Some(&w.data(&sentry)), &images, &platforms).unwrap().state, "up to date");
    w.print();
}
