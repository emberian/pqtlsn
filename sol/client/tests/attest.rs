//! Attested seats in LiteSVM, with the secp256r1 precompile and v1 (4,096 B) transactions.
//!
//! * `real_intel_quote_*` loads the production build (`SOL_PQTLSN_SO`, default
//!   `target/deploy/pqtlsn_sol_program.so`, Intel's root pinned), posts Intel's real collateral
//!   for Phala's up-to-date TDX quote at 2025-07-01, and registers that quote for a seat it cannot
//!   bind (its REPORTDATA is Phala's): the program must run every check and refuse only the binding,
//!   which is the last check. That shows the chain verifies a real DCAP chain, and it measures CU
//!   and bytes.
//! * `test_pki_*` loads a build with `--features attest-test-root` (`SOL_PQTLSN_ATTEST_SO`, default
//!   `target/deploy/pqtlsn_sol_program_attest_test.so`), whose root is the test PKI's: the accept
//!   path, the account a consumer reads, and the refusals. That build serves attested seats only
//!   at the program id it was built for, `PQTLSN_TEST_ROOT_PROGRAM` (base58), which these tests
//!   read at run time too and load it at (`sol/DEPLOY.md`); `test_pki_build_refuses_another_id`
//!   loads it elsewhere.
//!
//! Each test prints a table: instruction, CU, transaction bytes.

use litesvm::LiteSVM;
use pqtlsn_attest::host::{CollateralV3, HostSha};
use pqtlsn_attest::{binding, test_pki};
use pqtlsn_sol_client::{attest, v1_transaction, Ix};
use pqtlsn_sol_wire::attest as wa;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_signer::Signer;
use std::path::PathBuf;

const REAL_QUOTE: &[u8] = include_bytes!("../../../crates/pqtlsn-attest/tests/data/tdx_quote");
const REAL_COLLATERAL: &str = include_str!("../../../crates/pqtlsn-attest/tests/data/tdx_quote_collateral.json");
const GENESIS: [u8; 32] = [0x5e; 32];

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
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = unix;
        svm.set_sysvar(&clock);
        let owner = Keypair::new();
        svm.airdrop(&owner.pubkey(), 100_000_000_000).unwrap();
        Self { svm, program, owner, rows: Vec::new() }
    }

    fn send(&mut self, label: &str, ixs: &[Instruction]) -> Result<u64, (u64, String)> {
        self.svm.expire_blockhash();
        let tx = v1_transaction(ixs, &[&self.owner], self.svm.latest_blockhash()).map_err(|e| (0, e))?;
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

    fn seat(&mut self, pk: &[u8; 40]) -> Address {
        let ix = Ix::new(self.program);
        let create = ix.create_seat(self.owner.pubkey(), &GENESIS, pk, 1_000_000);
        self.send("CreateSeat", &[create]).unwrap();
        ix.pdas.seat(&self.owner.pubkey(), &GENESIS, pk, 1_000_000)
    }

    /// Post `c` as `pqtlsn-sol tdx-collateral post` does: [`attest::post_plan`] over the accounts
    /// the program holds, sending only what is missing or newer. Returns the items sent.
    fn post_all(&mut self, quote: &[u8], c: &CollateralV3, root: &[u8; 64]) -> usize {
        // The collateral is the quote's (`tdx-collateral post --quote` checks the same).
        attest::collateral_is_for(quote, c, root).unwrap();
        let svm = &self.svm;
        let program = self.program;
        let held = |a: &Address| svm.get_account(a).filter(|x| x.owner == program).map(|x| x.data);
        let (items, _) = attest::post_plan(&self.program, &self.owner.pubkey(), c, root, held).unwrap();
        let n = items.len();
        for it in &items {
            self.send_item(it).unwrap_or_else(|e| panic!("{}: {e}", it.label));
        }
        n
    }

    /// One collateral item as `tdx-collateral post` sends it: one transaction, or a buffer's
    /// writes and its post sent again until the buffer is gone. Returns (transactions, CU).
    fn send_item(&mut self, it: &attest::Item) -> Result<(usize, u64), String> {
        match &it.tx {
            attest::Tx::One(ixs) => self.send(it.label, ixs).map(|cu| (1, cu)).map_err(|(_, e)| e),
            attest::Tx::Buffered { buffer, writes, post } => {
                for w in writes {
                    self.send(&format!("{} (write)", it.label), w).map_err(|(_, e)| e)?;
                }
                let (mut n, mut cu) = (writes.len(), 0);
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

#[test]
fn real_intel_quote_checks_on_chain_up_to_its_binding() {
    let mut w = W::new(so("SOL_PQTLSN_SO", "pqtlsn_sol_program.so"), 1_751_328_000);
    let c = CollateralV3::from_json(REAL_COLLATERAL).unwrap();
    w.post_all(REAL_QUOTE, &c, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY);
    let seat = w.seat(&[7; 40]);
    let owner = w.owner.pubkey();
    let ixs =
        attest::register(&w.program, &owner, &seat, REAL_QUOTE, &[1; 32], b"seat.example:47910", &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY).unwrap();
    let (cu, logs) = w.send("RegisterAttestedSeat (real quote)", &ixs).unwrap_err();
    w.print();
    assert!(logs.contains("Custom(30)"), "{logs}");
    // The refusal is the binding, the last check: every signature, the chain, the CRLs and the
    // TCB levels of a real Intel quote passed on-chain.
    let why = base64_log(&logs);
    assert!(why.iter().any(|l| l.contains("REPORTDATA is not the seat's binding")), "{why:?}");
    assert!(cu > 0);
    // Collateral cannot be replaced by the same (not newer) document.
    let again = attest::post_collateral(&w.program, &owner, REAL_QUOTE, &c, &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY).unwrap();
    assert!(w.send("PostTdxTcbInfo again", &again[4]).is_err());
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

/// The program id the test-root build was built for (`PQTLSN_TEST_ROOT_PROGRAM`).
fn test_root_program() -> Address {
    let id = std::env::var("PQTLSN_TEST_ROOT_PROGRAM").expect("PQTLSN_TEST_ROOT_PROGRAM: the id the attest-test-root build was built for");
    Address::from_str_const(&id)
}

fn test_world() -> (W, test_pki::Spec) {
    let spec = test_pki::Spec::default();
    (W::at(so("SOL_PQTLSN_ATTEST_SO", "pqtlsn_sol_program_attest_test.so"), spec.issued + 86_400, test_root_program()), spec)
}

/// A test-root build deployed at an id it was not built for (as if at a production id) refuses
/// every attested-seat instruction, the first collateral post included.
#[test]
fn test_pki_build_refuses_another_id() {
    let spec = test_pki::Spec::default();
    let mut w = W::at(so("SOL_PQTLSN_ATTEST_SO", "pqtlsn_sol_program_attest_test.so"), spec.issued + 86_400, Address::new_from_array([0x9d; 32]));
    let (quote, c) = test_pki::make(&spec);
    let (_, ca, _) = test_pki::certs(&quote, &c);
    let ix = attest::post_ca(&w.program, &w.owner.pubkey(), &ca, &pqtlsn_attest::TEST_ROOT_KEY).unwrap();
    let err = w.send("PostTdxCa at a foreign id", &ix).expect_err("refused");
    assert!(err.1.contains("Custom(30)"), "{}", err.1);
}

#[test]
fn test_pki_seat_registers_and_a_consumer_reads_it() {
    let (mut w, spec) = test_world();
    let pk = [7u8; 40];
    let link = [0x1c; 32];
    let rd = binding::report_data(&HostSha, &w.program.to_bytes(), &GENESIS, &pk, &link);
    let (quote, c) = test_pki::make(&test_pki::Spec { report_data: rd, ..spec });
    w.post_all(&quote, &c, &pqtlsn_attest::TEST_ROOT_KEY);
    let seat = w.seat(&pk);
    let owner = w.owner.pubkey();
    let ixs = attest::register(&w.program, &owner, &seat, &quote, &link, b"seat.example:47910", &pqtlsn_attest::TEST_ROOT_KEY).unwrap();
    w.send("RegisterAttestedSeat", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.print();
    let s = w.svm.get_account(&seat).unwrap();
    let a = w.svm.get_account(&attest::attestation_address(&w.program, &seat)).unwrap();
    assert!(wa::attested_seat(&seat.to_bytes(), &s.data, &a.data, 1_000, &wa::INTEL_ROOT).is_none(), "a test-root record is never Intel's");
    assert_eq!(a.data[wa::attestation::ROOT..wa::attestation::ROOT + 32], wa::TEST_ROOT);
    let got = wa::attested_seat(&seat.to_bytes(), &s.data, &a.data, 1_000, &wa::TEST_ROOT).expect("attested");
    let q = pqtlsn_attest::quote::Quote::parse(&quote).unwrap();
    assert_eq!(*got.measurement, binding::measurement(&HostSha, &q));
    assert_eq!((got.platform, got.status, *got.link_key_hash), (wa::PLATFORM_TDX, 0, link));
    assert_eq!(&a.data[wa::attestation::ENDPOINT..wa::attestation::ENDPOINT + 18], b"seat.example:47910");
}

#[test]
fn test_pki_refusals_on_chain() {
    let (mut w, spec) = test_world();
    let pk = [8u8; 40];
    let link = [0x2d; 32];
    let rd = binding::report_data(&HostSha, &w.program.to_bytes(), &GENESIS, &pk, &link);
    let (quote, c) = test_pki::make(&test_pki::Spec { report_data: rd, ..spec.clone() });
    w.post_all(&quote, &c, &pqtlsn_attest::TEST_ROOT_KEY);
    let seat = w.seat(&pk);
    let owner = w.owner.pubkey();
    let root = pqtlsn_attest::TEST_ROOT_KEY;
    // Another link key than the quote bound.
    let ixs = attest::register(&w.program, &owner, &seat, &quote, &[0; 32], b"", &root).unwrap();
    assert!(w.send("Register (other link key)", &ixs).is_err());
    // Without its precompile instruction: no signature counts.
    let ixs = attest::register(&w.program, &owner, &seat, &quote, &link, b"", &root).unwrap();
    assert!(w.send("Register (no precompile)", &ixs[1..]).is_err());
    // A quote bound to this seat's key from a debug TD.
    let (dbg, _) = test_pki::make(&test_pki::Spec { report_data: rd, td_attributes: [1, 0, 0, 0x10, 0, 0, 0, 0], ..spec });
    let ixs = attest::register(&w.program, &owner, &seat, &dbg, &link, b"", &root).unwrap();
    assert!(w.send("Register (debug TD)", &ixs).is_err());
    // Not the seat's owner.
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let ixs = attest::register(&w.program, &stranger.pubkey(), &seat, &quote, &link, b"", &root).unwrap();
    w.svm.expire_blockhash();
    let tx = v1_transaction(&ixs, &[&stranger], w.svm.latest_blockhash()).unwrap();
    assert!(w.svm.send_transaction(tx).is_err(), "a stranger registered");
    w.print();
}

/// `tdx-collateral post` twice: the second finds everything held and sends nothing; a newer TCB
/// info and QE identity (issued a day later) are the only items it sends then. And
/// `register-attested-seat --create`: CreateSeat, the precompile and RegisterAttestedSeat in one
/// v1 transaction.
#[test]
fn test_pki_post_plan_and_one_transaction_registration() {
    let (mut w, spec) = test_world();
    let pk = [9u8; 40];
    let link = [0x3e; 32];
    let rd = binding::report_data(&HostSha, &w.program.to_bytes(), &GENESIS, &pk, &link);
    let (quote, c) = test_pki::make(&test_pki::Spec { report_data: rd, ..spec.clone() });
    let root = pqtlsn_attest::TEST_ROOT_KEY;
    assert_eq!(w.post_all(&quote, &c, &root), 6);
    assert_eq!(w.post_all(&quote, &c, &root), 0, "all held: nothing to send");
    // Collateral issued a day later (same keys, a new CRL and documents): the CRLs, TCB info and
    // QE identity are newer, the CAs held already.
    let (_, later) = test_pki::make(&test_pki::Spec { report_data: rd, issued: spec.issued + 3_600, ..spec.clone() });
    let mut clock: solana_clock::Clock = w.svm.get_sysvar();
    clock.unix_timestamp = spec.issued + 86_400 + 3_600;
    w.svm.set_sysvar(&clock);
    assert_eq!(w.post_all(&quote, &later, &root), 4);
    let owner = w.owner.pubkey();
    let create = attest::SeatArg::Create { genesis: GENESIS, pk, expiry: 1_000_000 };
    let (seat, ixs) = attest::register_seat(&w.program, &owner, &create, &quote, &link, b"seat.example:47910", &root).unwrap();
    assert_eq!(ixs.len(), 3);
    w.send("CreateSeat+RegisterAttestedSeat", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.print();
    let s = w.svm.get_account(&seat).unwrap();
    let a = w.svm.get_account(&attest::attestation_address(&w.program, &seat)).unwrap();
    assert!(wa::attested_seat(&seat.to_bytes(), &s.data, &a.data, 1_000, &wa::TEST_ROOT).is_some());
    // The same transaction for Intel's real quote (Phala's, a 1,269-byte PCK leaf) fits too.
    let create = attest::SeatArg::Create { genesis: GENESIS, pk, expiry: 1_000_000 };
    let (_, ixs) = attest::register_seat(&w.program, &owner, &create, REAL_QUOTE, &link, &[b'x'; 64], &pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY).unwrap();
    let tx = v1_transaction(&ixs, &[&w.owner], w.svm.latest_blockhash()).unwrap();
    println!("CreateSeat+RegisterAttestedSeat, real Intel quote, 64-byte endpoint: {} B", wincode::serialize(&tx).unwrap().len());
}

const PCS: &str = "tests/data/pcs-2026-12-10";
/// 2026-12-10T21:32:12Z, when the recorded PCS responses were fetched.
const PCS_FETCHED: i64 = 1_796_938_332;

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
    let root = pqtlsn_attest::INTEL_SGX_ROOT_CA_KEY;
    // First a tampered TCB info: everything else posted, the TCB info refused at the end of its
    // verification.
    let mut w = W::new(so("SOL_PQTLSN_SO", "pqtlsn_sol_program.so"), PCS_FETCHED);
    let mut bad = recorded_pcs();
    let at = bad.tcb_info.find("\"tcbEvaluationDataNumber\":").unwrap() + 26;
    let mut b = bad.tcb_info.into_bytes();
    b[at] ^= 1;
    bad.tcb_info = String::from_utf8(b).unwrap();
    let items = attest::collateral_items(&w.program, &w.owner.pubkey(), &bad, &root).unwrap();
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
    let items = attest::collateral_items(&w.program, &w.owner.pubkey(), &c, &root).unwrap();
    let mut txs = 0;
    for it in &items {
        txs += w.send_item(it).unwrap_or_else(|e| panic!("{}: {e}", it.label)).0;
    }
    w.print();
    println!("all six items: {txs} transactions");
    let tcb = w.svm.get_account(&items[4].held).expect("TCB info held");
    let held = pqtlsn_attest::collateral::TcbInfo::new(&tcb.data[wa::tcb::BODY..]).unwrap();
    assert_eq!((held.fmspc(), held.eval()), ([0xb0, 0xc0, 0x6f, 0, 0, 0], 20));
    // The buffer is closed, its rent back to the poster.
    let attest::Tx::Buffered { buffer, .. } = &items[4].tx else { unreachable!() };
    assert!(w.svm.get_account(buffer).is_none_or(|a| a.lamports == 0));
    // Posting it again is refused as not newer; the plan skips it.
    let program = w.program;
    let (again, skipped) = attest::post_plan(&w.program, &w.owner.pubkey(), &c, &root, |a| {
        w.svm.get_account(a).filter(|x| x.owner == program && x.lamports > 0).map(|x| x.data)
    })
    .unwrap();
    assert_eq!((again.len(), skipped.len()), (0, 6));
}

/// The test-root build: a TCB info larger than a transaction (Spec::tcb_advisories) goes through
/// the buffer, and the seat registers against it.
#[test]
fn test_pki_large_tcb_info_is_buffered_and_registers() {
    let (mut w, spec) = test_world();
    let pk = [0x44u8; 40];
    let link = [0x4f; 32];
    let rd = binding::report_data(&HostSha, &w.program.to_bytes(), &GENESIS, &pk, &link);
    let (quote, c) = test_pki::make(&test_pki::Spec { report_data: rd, tcb_advisories: 250, ..spec });
    assert!(c.tcb_info.len() > 4_096, "{} B", c.tcb_info.len());
    let root = pqtlsn_attest::TEST_ROOT_KEY;
    let items = attest::collateral_items(&w.program, &w.owner.pubkey(), &c, &root).unwrap();
    let attest::Tx::Buffered { buffer, writes, post } = &items[4].tx else { panic!("the TCB info is buffered") };
    // A buffer abandoned after its first write: a stranger cannot close it, its poster can.
    w.send("buffer write", &writes[0]).unwrap();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    w.svm.expire_blockhash();
    let tx = v1_transaction(&[attest::buffer_close(&w.program, &stranger.pubkey(), buffer)], &[&stranger], w.svm.latest_blockhash()).unwrap();
    assert!(w.svm.send_transaction(tx).is_err(), "a stranger closed the buffer");
    // Its post refuses an incomplete document.
    assert!(w.send("buffer post (incomplete)", post).is_err());
    let before = w.svm.get_balance(&w.owner.pubkey()).unwrap();
    w.send("buffer close", &[attest::buffer_close(&w.program, &w.owner.pubkey(), buffer)]).unwrap();
    assert!(w.svm.get_balance(&w.owner.pubkey()).unwrap() > before, "the rent came back");
    assert_eq!(w.post_all(&quote, &c, &root), 6);
    let create = attest::SeatArg::Create { genesis: GENESIS, pk, expiry: 1_000_000 };
    let owner = w.owner.pubkey();
    let (seat, ixs) = attest::register_seat(&w.program, &owner, &create, &quote, &link, b"seat.example:47910", &root).unwrap();
    w.send("CreateSeat+RegisterAttestedSeat", &ixs).unwrap_or_else(|(_, e)| panic!("{e}"));
    w.print();
    let s = w.svm.get_account(&seat).unwrap();
    let a = w.svm.get_account(&attest::attestation_address(&w.program, &seat)).unwrap();
    assert!(wa::attested_seat(&seat.to_bytes(), &s.data, &a.data, 1_000, &wa::TEST_ROOT).is_some());
}
