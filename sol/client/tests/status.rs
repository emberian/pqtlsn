//! `pqtlsn-sol status` against a cluster in this process (`common::rpc`: LiteSVM behind JSON-RPC,
//! no program loaded): each test sets the accounts a condition is made of, then reads them through
//! the command's own code (`status::gather`, `cli::status::run`) as an operator's cron job does,
//! and expects the finding's code and the exit status. Each warning and failure the command gives
//! (`docs/OPERATING.md`) is here, beside a healthy deployment that exits 0.
//!
//! ```text
//! (cd sol && cargo test -p pqtlsn-sol-client --test status)
//! ```

mod common;

use common::rpc::{Validator, GENESIS, PROGRAM};
use common::*;
use pqtlsn_attest::collateral as col;
use pqtlsn_attest::test_pki;
use pqtlsn_sol_client::attest::{attestation_address, ca_address, crl_address, qe_address, tcb_address};
use pqtlsn_sol_client::ctx::{Ctx, Global};
use pqtlsn_sol_client::out::Out;
use pqtlsn_sol_client::status::{self, DaemonKind, DaemonWatch, Level, Opts, Report, WalletWatch, Watch};
use pqtlsn_sol_client::{cli, token, DREGG_MINT_MAINNET, TOKEN_2022};
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_wire::account::{request as rq, seat as st};
use pqtlsn_sol_wire::attest as wa;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// The chain's time in every test: slot and Unix seconds.
const SLOT: u64 = 50_000_000;
const UNIX: i64 = 1_797_000_000;
const HEIGHT: usize = 16;
const DAY: i64 = 86_400;

/// One test's cluster and profile.
struct T {
    v: Arc<Validator>,
    dir: PathBuf,
    rpc: String,
}

fn t(name: &str) -> T {
    let v = Validator::bare();
    {
        let mut svm = v.svm.lock().unwrap();
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = SLOT;
        clock.unix_timestamp = UNIX;
        svm.set_sysvar(&clock);
    }
    let rpc = v.serve();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("status-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    T { v, dir, rpc }
}

impl T {
    fn set(&self, at: Address, data: Vec<u8>) {
        self.v.svm.lock().unwrap().set_account(at, account(&PROGRAM, 1_000_000_000, data)).unwrap();
    }

    fn set_lamports(&self, at: Address, lamports: u64) {
        self.v.svm.lock().unwrap().set_account(at, account(&[0; 32], lamports, vec![])).unwrap();
    }

    fn set_dregg(&self, owner: &Address, amount: u64) {
        let at = pqtlsn_sol_client::associated_token(owner, &DREGG_MINT_MAINNET);
        self.v
            .svm
            .lock()
            .unwrap()
            .set_account(at, account(&TOKEN_2022, 2_000_000, token::associated_account(&DREGG_MINT_MAINNET, owner, amount)))
            .unwrap();
    }

    /// The profile `p` of this test's cluster, with `[status]` `watch` and seats `seats` (name,
    /// account, tcp).
    fn ctx(&self, watch: &Watch, seats: &[(&str, Address, Option<String>)]) -> Ctx {
        self.ctx_at(&self.rpc, watch, seats)
    }

    fn ctx_at(&self, rpc: &str, watch: &Watch, seats: &[(&str, Address, Option<String>)]) -> Ctx {
        let mut text = format!(
            "default = \"p\"\n[p]\ncluster = \"local\"\nrpc = [\"{rpc}\"]\ngenesis = \"{}\"\ncommitment = \"confirmed\"\nmint = \"{}\"\nbuilder = \"{}\"\nprograms = {{ base = \"{}\" }}\n",
            base58(&GENESIS),
            base58(&DREGG_MINT_MAINNET),
            base58(&[5; 32]),
            base58(&PROGRAM)
        );
        for (name, a, tcp) in seats {
            text.push_str(&format!("[p.seats.{name}]\naccount = \"{}\"\n", base58(a)));
            if let Some(tcp) = tcp {
                text.push_str(&format!("tcp = \"{tcp}\"\n"));
            }
        }
        let mut profiles: toml::Table = toml::from_str(&text).unwrap();
        profiles.get_mut("p").unwrap().as_table_mut().unwrap().insert("status".into(), toml::Value::try_from(watch).unwrap());
        let path = self.dir.join("profiles.toml");
        std::fs::write(&path, toml::to_string(&profiles).unwrap()).unwrap();
        Ctx::load(&self.global()).unwrap()
    }

    fn global(&self) -> Global {
        Global { profiles: Some(self.dir.join("profiles.toml")), json: true, yes: true, ..Global::default() }
    }

    fn look(&self, ctx: &Ctx) -> Report {
        status::gather(
            ctx,
            &ctx.profile.status.clone().unwrap_or_default(),
            &Opts { probe: true, probe_timeout: Duration::from_secs(2), history: true },
        )
    }

    /// [`T::look`] without dialing the seats (their endpoints here are names nothing resolves).
    fn look_unprobed(&self, ctx: &Ctx) -> Report {
        status::gather(ctx, &ctx.profile.status.clone().unwrap_or_default(), &Opts { probe: false, ..Opts::default() })
    }
}

/// Seat account bytes: owner, key expiry, `used` leaves taken, `ATTESTED_UNTIL`.
fn seat(owner: &Address, expiry: u64, used: usize, attested_until: u32) -> Vec<u8> {
    let mut d = vec![0u8; st::len(HEIGHT)];
    d[..8].copy_from_slice(&st::MAGIC);
    d[st::OWNER..st::OWNER + 32].copy_from_slice(owner);
    d[st::ATTESTED_UNTIL..st::ATTESTED_UNTIL + 4].copy_from_slice(&attested_until.to_le_bytes());
    d[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
    d[st::HEIGHT] = HEIGHT as u8;
    for i in 0..used {
        d[st::LEAVES + i / 8] |= 1 << (i % 8);
    }
    d
}

/// An attestation record of `seat`: valid until `valid_until`, last registered at `registered`,
/// at `endpoint`, on the test PKI's platform.
fn record(seat: &Address, valid_until: i64, registered: i64, endpoint: &str) -> Vec<u8> {
    use wa::{appraisal as ap, attestation as at};
    let mut d = vec![0u8; at::LEN];
    d[..8].copy_from_slice(&at::MAGIC);
    d[at::SEAT..at::SEAT + 32].copy_from_slice(seat);
    d[at::VALID_UNTIL..at::VALID_UNTIL + 8].copy_from_slice(&valid_until.to_le_bytes());
    d[at::ENDPOINT..at::ENDPOINT + endpoint.len()].copy_from_slice(endpoint.as_bytes());
    let a = &mut d[at::APPRAISAL..];
    a[ap::TEE] = wa::TEE_TDX;
    a[ap::PCK_CA] = col::CA_PLATFORM;
    a[ap::UNIX..ap::UNIX + 8].copy_from_slice(&registered.to_le_bytes());
    a[ap::FMSPC..ap::FMSPC + 6].copy_from_slice(&test_pki::FMSPC);
    a[ap::ROOT..ap::ROOT + 32].copy_from_slice(&wa::TEST_ROOT);
    d
}

/// An attested seat of `owner` at `endpoint`: its account and record, registered at `registered`
/// and counting until `until`.
fn attested(t: &T, owner: &Address, endpoint: &str, registered: i64, until: i64) -> Address {
    let s = unique();
    t.set(s, seat(owner, SLOT + 10_000_000, 3, until as u32));
    t.set(attestation_address(&PROGRAM, &s), record(&s, until, registered, endpoint));
    s
}

/// The test PKI's collateral issued `age` seconds before the chain's time, held as the program
/// holds it (the accounts `PostTdx*` write).
fn collateral(t: &T, age: i64) {
    let issued = UNIX - age;
    let (_, c) = test_pki::make(&test_pki::Spec { issued, ..test_pki::Spec::default() });
    let pck = pqtlsn_sol_client::pcs::pck_ca(&c).unwrap();
    let held = pqtlsn_attest::host::hold(&c, &pck, issued + 1, &test_pki::root_key()).unwrap();
    let ca = col::Ca::new(&held.pck_ca).unwrap();
    let ca_at = ca_address(&PROGRAM, &ca.key());
    let mut d = wa::ca::MAGIC.to_vec();
    d.extend_from_slice(&held.pck_ca);
    t.set(ca_at, d);
    let crl = |issuer: [u8; 32], der: &[u8]| {
        let mut d = vec![0u8; wa::crl::LEN];
        d[..8].copy_from_slice(&wa::crl::MAGIC);
        d[wa::crl::ISSUER..wa::crl::ISSUER + 32].copy_from_slice(&issuer);
        d[wa::crl::DER_LEN..wa::crl::DER].copy_from_slice(&(der.len() as u16).to_le_bytes());
        d[wa::crl::DER..wa::crl::DER + der.len()].copy_from_slice(der);
        d
    };
    t.set(crl_address(&PROGRAM, &ca_at), crl(ca_at, &held.pck_crl));
    t.set(crl_address(&PROGRAM, &wa::ROOT_ISSUER), crl(wa::ROOT_ISSUER, &held.root_crl));
    let mut tcb = wa::tcb::MAGIC.to_vec();
    tcb.extend_from_slice(&held.tcb_signing);
    tcb.extend_from_slice(&held.tcb_info[..]);
    t.set(tcb_address(&PROGRAM, &test_pki::FMSPC), tcb);
    let mut qe = wa::qe::MAGIC.to_vec();
    qe.extend_from_slice(&held.tcb_signing);
    qe.extend_from_slice(&held.qe_identity[..]);
    t.set(qe_address(&PROGRAM), qe);
}

/// A request head: `state`, served by `seat` (committed with commit-by `commit_by`), listing
/// `seats`, struck `struck`, opened at `opened`, made by `requester`.
fn request(state: u8, seat: Address, seats: &[Address], struck: u8, commit_by: u64, opened: u64, requester: Address) -> Vec<u8> {
    let mut d = vec![0u8; rq::HEAD_LEN];
    d[..8].copy_from_slice(&rq::MAGIC);
    d[rq::STATE] = state;
    d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&requester);
    d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&seat);
    d[rq::N_SEATS] = seats.len() as u8;
    for (i, s) in seats.iter().enumerate() {
        d[rq::SEATS + 32 * i..rq::SEATS + 32 * i + 32].copy_from_slice(s);
    }
    d[rq::STRUCK] = struck;
    d[rq::COMMIT_BY..rq::COMMIT_BY + 8].copy_from_slice(&commit_by.to_le_bytes());
    d[rq::OPENED_SLOT..rq::OPENED_SLOT + 8].copy_from_slice(&opened.to_le_bytes());
    d
}

fn codes(r: &Report, level: Level) -> Vec<&'static str> {
    let mut c: Vec<&'static str> = r.findings.iter().filter(|f| f.level == level).map(|f| f.code).collect();
    c.sort_unstable();
    c.dedup();
    c
}

fn has(r: &Report, level: Level, code: &str) -> bool {
    r.findings.iter().any(|f| f.level == level && f.code == code)
}

/// A healthy deployment: an attested seat registered an hour ago, a plain seat with years left,
/// fresh collateral, funded wallets, nothing stuck. Exit 0, through the command itself.
#[test]
fn a_healthy_deployment_exits_zero() {
    let t = t("healthy");
    let owner = unique();
    let a = attested(&t, &owner, "", UNIX - 3600, UNIX - 3600 + 2 * DAY);
    let plain = unique();
    t.set(plain, seat(&owner, SLOT + 400_000_000, 10, 0));
    collateral(&t, DAY);
    let wallet = unique();
    t.set_lamports(wallet, 1_000_000_000);
    t.set_dregg(&wallet, 500_000_000);
    let w = Watch {
        owners: vec![base58(&owner)],
        wallets: vec![WalletWatch { name: "payer".into(), address: base58(&wallet), min_sol: 0.05, min_dregg: 100.0 }],
        ..Watch::default()
    };
    let ctx = t.ctx(&w, &[("plain", plain, None)]);
    let r = t.look(&ctx);
    assert_eq!(r.verdict(), Level::Ok, "{:#?}", r.findings);
    assert_eq!(r.seats.len(), 2, "the attested seat found by its owner, the plain one by the profile");
    assert!(r.seats.iter().any(|s| s["address"] == base58(&a) && s["role"] == "current"));
    assert_eq!(r.collateral["items"].as_array().unwrap().len(), 4, "TCB info, QE identity, PCK CRL, root CRL");
    let mut out = Out::new(true);
    cli::status::run(&t.global(), args(), &mut out).unwrap();
    assert_eq!(out.field("verdict"), Some(&serde_json::json!("ok")));
    assert_eq!(out.finish(Ok(())), ExitCode::SUCCESS);
}

fn args() -> cli::status::Args {
    cli::status::Args { watch: false, every_s: 300, on_change: None, no_probe: false, no_history: false, stuck_slots: None }
}

/// Exit 1 on a warning and 2 on a failure, through the command's own exit.
#[test]
fn the_exit_status_is_the_verdict() {
    let t = t("exit");
    let wallet = unique();
    let w = |sol: u64| {
        t.set_lamports(wallet, sol);
        Watch { wallets: vec![WalletWatch { name: "payer".into(), address: base58(&wallet), min_sol: 0.05, min_dregg: 0.0 }], ..Watch::default() }
    };
    for (lamports, code) in [(1_000_000_000, 0u8), (30_000_000, 1), (1_000_000, 2)] {
        t.ctx(&w(lamports), &[]);
        let mut out = Out::new(true);
        cli::status::run(&t.global(), args(), &mut out).unwrap();
        assert_eq!(out.finish(Ok(())), ExitCode::from(code), "{lamports} lamports");
    }
}

/// The seat conditions of a plain seat: missing, expired, all leaves taken (failing); expiring
/// within a week, under a tenth of its leaves left (warnings).
#[test]
fn plain_seat_conditions() {
    let t = t("plain");
    let owner = unique();
    let (missing, expired, spent, expiring, low) = (unique(), unique(), unique(), unique(), unique());
    t.set(expired, seat(&owner, SLOT - 1, 0, 0));
    t.set(spent, seat(&owner, SLOT + 400_000_000, 1 << HEIGHT, 0));
    // Six days at the fastest slot (150 ms).
    t.set(expiring, seat(&owner, SLOT + 6 * 86_400 * 1000 / 150, 0, 0));
    t.set(low, seat(&owner, SLOT + 400_000_000, (1 << HEIGHT) - 100, 0));
    let ctx = t.ctx(
        &Watch::default(),
        &[("missing", missing, None), ("expired", expired, None), ("spent", spent, None), ("expiring", expiring, None), ("low", low, None)],
    );
    let r = t.look(&ctx);
    assert_eq!(codes(&r, Level::Fail), ["seat_expired", "seat_key_spent", "seat_missing"], "{:#?}", r.findings);
    assert_eq!(codes(&r, Level::Warn), ["seat_expiring", "seat_leaves_low"], "{:#?}", r.findings);
    for (s, code) in
        [(missing, "seat_missing"), (expired, "seat_expired"), (spent, "seat_key_spent"), (expiring, "seat_expiring"), (low, "seat_leaves_low")]
    {
        assert!(r.findings.iter().any(|f| f.code == code && f.subject.contains(&base58(&s))), "{code}");
    }
    assert_eq!(r.verdict(), Level::Fail);
}

/// An attested seat whose registration lapsed (failing, and its owner has no live seat), one
/// whose registration counts for under a day (a renewal missed), one whose key is spent (its
/// successor is due: a warning only), and a retired identity its successor replaced at the same
/// endpoint that nothing holds open any more (unclosed).
#[test]
fn attested_seat_conditions() {
    let t = t("attested");
    let lapsed_owner = unique();
    let lapsed = attested(&t, &lapsed_owner, "seat.example:1", UNIX - 3 * DAY, UNIX - DAY);
    let owner = unique();
    let short = attested(&t, &owner, "seat.example:2", UNIX - 30 * 3600, UNIX + 18 * 3600);
    let old = attested(&t, &owner, "seat.example:3", UNIX - 20 * 3600, UNIX + 28 * 3600);
    let new = attested(&t, &owner, "seat.example:3", UNIX - 3600, UNIX + 47 * 3600);
    let spent = unique();
    t.set(spent, seat(&owner, SLOT + 10_000_000, 1 << HEIGHT, (UNIX + DAY) as u32));
    t.set(attestation_address(&PROGRAM, &spent), record(&spent, UNIX + DAY + 3600, UNIX - 3600, "seat.example:4"));
    collateral(&t, DAY);
    let ctx = t.ctx(&Watch { owners: vec![base58(&lapsed_owner), base58(&owner)], ..Watch::default() }, &[]);
    let r = t.look_unprobed(&ctx);
    assert_eq!(codes(&r, Level::Fail), ["owner_no_live_seat", "seat_attestation_lapsed"], "{:#?}", r.findings);
    assert!(r.findings.iter().any(|f| f.code == "seat_attestation_lapsed" && f.subject.contains(&base58(&lapsed))));
    assert!(r.findings.iter().any(|f| f.code == "owner_no_live_seat" && f.subject.contains(&base58(&lapsed_owner))));
    assert_eq!(codes(&r, Level::Warn), ["seat_attestation_short", "seat_key_spent", "seat_unclosed"], "{:#?}", r.findings);
    assert!(r.findings.iter().any(|f| f.code == "seat_attestation_short" && f.subject.contains(&base58(&short))));
    assert!(r.findings.iter().any(|f| f.code == "seat_unclosed" && f.subject.contains(&base58(&old))));
    assert!(!r.findings.iter().any(|f| f.subject.contains(&base58(&new))), "the current identity is healthy");
    assert!(r.findings.iter().any(|f| f.code == "seat_key_spent" && f.subject.contains(&base58(&spent))));
}

/// A retired identity that a request it endorsed may still be released for is not yet closable:
/// no `seat_unclosed` until its release end has passed.
#[test]
fn a_retired_identity_waits_for_its_release_window() {
    let t = t("retired");
    let owner = unique();
    let old = attested(&t, &owner, "seat.example:3", UNIX - 20 * 3600, UNIX + 28 * 3600);
    attested(&t, &owner, "seat.example:3", UNIX - 600, UNIX + 47 * 3600);
    collateral(&t, DAY);
    // Committed with the old identity, its release end 100 slots ahead.
    t.set(unique(), request(rq::COMMITTED, old, &[old], 0, SLOT + 100 - rq::RELEASE_WINDOW_SLOTS, SLOT - 500, unique()));
    let ctx = t.ctx(&Watch { owners: vec![base58(&owner)], ..Watch::default() }, &[]);
    assert!(!has(&t.look_unprobed(&ctx), Level::Warn, "seat_unclosed"));
    t.v.warp(SLOT + 101);
    let r = t.look_unprobed(&ctx);
    assert!(has(&r, Level::Warn, "seat_unclosed"), "{:#?}", r.findings);
    assert!(has(&r, Level::Fail, "request_unreleased"), "and the request it never released is stuck");
}

/// A seat that does not answer at its endpoint is failing; one that does is reachable.
#[test]
fn an_unreachable_seat_fails() {
    let t = t("probe");
    let owner = unique();
    let listening = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up = listening.local_addr().unwrap().to_string();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let (a, b) = (unique(), unique());
    t.set(a, seat(&owner, SLOT + 400_000_000, 0, 0));
    t.set(b, seat(&owner, SLOT + 400_000_000, 0, 0));
    let ctx = t.ctx(&Watch::default(), &[("up", a, Some(up)), ("down", b, Some(closed))]);
    let r = t.look(&ctx);
    assert_eq!(codes(&r, Level::Fail), ["seat_unreachable"], "{:#?}", r.findings);
    assert!(r.findings[0].subject.contains(&base58(&b)));
    assert_eq!(r.seats.iter().find(|s| s["address"] == base58(&a)).unwrap()["reachable"], true);
}

/// Requests: committed and not released by the release end (failing when a watched seat served
/// it, a warning when only the requester is watched); released and not opened past the stuck
/// bound (a warning), and past half the open grace (failing); a seat struck within the last day
/// (a warning) and one struck longer ago (nothing).
#[test]
fn request_conditions() {
    let t = t("requests");
    let owner = unique();
    let (s, other) = (unique(), unique());
    t.set(s, seat(&owner, SLOT + 400_000_000, 0, 0));
    let wallet = unique();
    t.set_lamports(wallet, 1_000_000_000);
    let end_ago = |slots: u64| SLOT - slots - rq::RELEASE_WINDOW_SLOTS;
    let (unreleased, mine, unopened, unopened_long, struck, struck_old, fine) =
        (unique(), unique(), unique(), unique(), unique(), unique(), unique());
    t.set(unreleased, request(rq::COMMITTED, s, &[s], 0, end_ago(10), SLOT - 5_000, unique()));
    t.set(mine, request(rq::COMMITTED, other, &[other], 0, end_ago(10), SLOT - 5_000, wallet));
    t.set(unopened, request(rq::RELEASED, s, &[s], 0, end_ago(status::STUCK_SLOTS + 1), SLOT - 5_000, unique()));
    t.set(unopened_long, request(rq::RELEASED, s, &[s], 0, end_ago(rq::OPEN_GRACE / 2 + 1), SLOT - 5_000, unique()));
    t.set(struck, request(rq::OPEN, [0; 32], &[other, s], 0b10, 0, SLOT - 1_000, unique()));
    t.set(struck_old, request(rq::OPEN, [0; 32], &[s], 0b1, 0, SLOT - pqtlsn_sol_wire::timing::DAY_SLOTS - 1, unique()));
    // Inside every bound: committed with its release window open, released within the stuck bound.
    t.set(fine, request(rq::RELEASED, s, &[s], 0, end_ago(status::STUCK_SLOTS - 1), SLOT - 5_000, unique()));
    t.set(unique(), request(rq::COMMITTED, s, &[s], 0, SLOT, SLOT - 100, unique()));
    let w = Watch {
        wallets: vec![WalletWatch { name: "requester".into(), address: base58(&wallet), min_sol: 0.05, min_dregg: 0.0 }],
        ..Watch::default()
    };
    let ctx = t.ctx(&w, &[("s", s, None)]);
    let r = t.look(&ctx);
    let about =
        |code: &str, level: Level, a: &Address| r.findings.iter().any(|f| f.code == code && f.level == level && f.subject.contains(&base58(a)));
    assert!(about("request_unreleased", Level::Fail, &unreleased));
    assert!(about("request_unreleased", Level::Warn, &mine));
    assert!(about("request_unopened", Level::Warn, &unopened));
    assert!(about("request_unopened", Level::Fail, &unopened_long));
    assert!(!r.findings.iter().any(|f| f.subject.contains(&base58(&fine))));
    let struck: Vec<_> = r.findings.iter().filter(|f| f.code == "seat_struck").collect();
    assert_eq!(struck.len(), 1, "{:#?}", r.findings);
    assert!(struck[0].detail.contains("struck from 1 request"), "the day-old strike does not count: {}", struck[0].detail);
    assert_eq!(r.requests["seen"], 8);
    assert_eq!(r.requests["stuck"].as_array().unwrap().len(), 4);
}

/// Collateral: none held for a watched platform (failing), older than the program's seven days
/// (failing), older than a keeper's refresh and one round (a warning); a day old (nothing). The
/// next post is due three days after the oldest document's issue.
#[test]
fn collateral_conditions() {
    let w = Watch { fmspc: vec![pqtlsn_crypto::hex(&test_pki::FMSPC)], ..Watch::default() };
    let t1 = t("collateral-missing");
    let r = t1.look(&t1.ctx(&w, &[]));
    assert_eq!(codes(&r, Level::Fail), ["collateral_missing"], "{:#?}", r.findings);
    for (age, fails, warns) in
        [(DAY, vec![], vec![]), (3 * DAY + 13 * 3600, vec![], vec!["collateral_due"]), (7 * DAY + 60, vec!["collateral_stale"], vec![])]
    {
        let t = t(&format!("collateral-{age}"));
        collateral(&t, age);
        let r = t.look(&t.ctx(&w, &[]));
        assert_eq!(codes(&r, Level::Fail), fails, "age {age}: {:#?}", r.findings);
        assert_eq!(codes(&r, Level::Warn), warns, "age {age}: {:#?}", r.findings);
        assert_eq!(r.collateral["next_post_due_unix"], serde_json::json!(UNIX - age + 3 * DAY), "age {age}");
    }
}

/// Wallets: under the SOL floor (a warning), under a fifth of it (failing), under the DREGG floor
/// (a warning); a wallet with no account at all is empty.
#[test]
fn wallet_conditions() {
    let t = t("wallets");
    let (rich, low, empty, poor, none) = (unique(), unique(), unique(), unique(), unique());
    t.set_lamports(rich, 1_000_000_000);
    t.set_dregg(&rich, 200_000_000);
    t.set_lamports(low, 40_000_000);
    t.set_lamports(empty, 9_000_000);
    t.set_lamports(poor, 1_000_000_000);
    t.set_dregg(&poor, 50_000_000);
    let wl = |name: &str, a: &Address, dregg: f64| WalletWatch { name: name.into(), address: base58(a), min_sol: 0.05, min_dregg: dregg };
    let w = Watch {
        wallets: vec![wl("rich", &rich, 100.0), wl("low", &low, 0.0), wl("empty", &empty, 0.0), wl("poor", &poor, 100.0), wl("none", &none, 0.0)],
        ..Watch::default()
    };
    let r = t.look(&t.ctx(&w, &[]));
    let of = |a: &Address| r.findings.iter().filter(|f| f.subject.contains(&base58(a))).map(|f| (f.level, f.code)).collect::<Vec<_>>();
    assert_eq!(of(&rich), []);
    assert_eq!(of(&low), [(Level::Warn, "wallet_low")]);
    assert_eq!(of(&empty), [(Level::Fail, "wallet_empty")]);
    assert_eq!(of(&poor), [(Level::Warn, "wallet_low_dregg")]);
    assert_eq!(of(&none), [(Level::Fail, "wallet_empty")]);
}

fn set_mtime(p: &std::path::Path, ago: Duration) {
    std::fs::File::options().write(true).open(p).unwrap().set_modified(SystemTime::now() - ago).unwrap();
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as i64
}

/// Daemons on this machine: a PID file naming no process, or a process that is not the daemon
/// (failing); a log quiet past its bound, a log with error lines in its last hour (warnings); a
/// running daemon with a fresh log and old errors only (nothing).
#[test]
fn daemon_conditions() {
    let t = t("daemons");
    let d = &t.dir;
    // A process of ours that has ended: its PID names nothing (or, reused, not a `sleep`).
    let mut gone = std::process::Command::new("true").spawn().unwrap();
    let gone_pid = gone.id();
    gone.wait().unwrap();
    let mut sleeper = std::process::Command::new("sleep").arg("60").spawn().unwrap();
    std::fs::write(d.join("gone.pid"), format!("{gone_pid}\n")).unwrap();
    std::fs::write(d.join("me.pid"), std::process::id().to_string()).unwrap();
    std::fs::write(d.join("sleep.pid"), sleeper.id().to_string()).unwrap();
    std::fs::write(d.join("quiet.log"), "{\"t\":1,\"ev\":\"start\"}\n").unwrap();
    set_mtime(&d.join("quiet.log"), Duration::from_secs(7200));
    let now = now_ms();
    std::fs::write(
        d.join("errors.log"),
        format!(
            "{{\"t\":{},\"ev\":\"register_refused\",\"error\":\"old\"}}\n{{\"t\":{},\"ev\":\"collateral_unfetched\",\"error\":\"PCS: timed out\"}}\n",
            now - 7_200_000,
            now - 60_000
        ),
    )
    .unwrap();
    std::fs::write(d.join("fine.log"), format!("{{\"t\":{},\"ev\":\"register_refused\",\"error\":\"long ago\"}}\n", now - 7_200_000)).unwrap();
    let dw = |name: &str, kind: DaemonKind, pid: Option<&str>, log: Option<&str>, stale: Option<u64>, expect: Option<&str>| DaemonWatch {
        name: name.into(),
        kind,
        pid_file: pid.map(|p| d.join(p)),
        log: log.map(|l| d.join(l)),
        stale_s: stale,
        expect: expect.map(str::to_string),
    };
    let w = Watch {
        daemons: vec![
            dw("gone", DaemonKind::Prover, Some("gone.pid"), None, None, Some("sleep")),
            dw("reused", DaemonKind::Keeper, Some("me.pid"), None, None, Some("no-such-daemon-word")),
            dw("nofile", DaemonKind::Seat, Some("absent.pid"), None, None, None),
            dw("quiet", DaemonKind::Keeper, None, Some("quiet.log"), Some(600), None),
            dw("errors", DaemonKind::Supervisor, None, Some("errors.log"), None, None),
            dw("fine", DaemonKind::Other, Some("sleep.pid"), Some("fine.log"), Some(600), Some("sleep")),
        ],
        ..Watch::default()
    };
    let r = t.look(&t.ctx(&w, &[]));
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    let of = |n: &str| r.findings.iter().filter(|f| f.subject == format!("daemon {n}")).map(|f| (f.level, f.code)).collect::<Vec<_>>();
    assert_eq!(of("gone"), [(Level::Fail, "daemon_down")], "{:#?}", r.findings);
    assert_eq!(of("reused"), [(Level::Fail, "daemon_down")]);
    assert_eq!(of("nofile"), [(Level::Fail, "daemon_down")]);
    assert_eq!(of("quiet"), [(Level::Warn, "daemon_quiet")]);
    assert_eq!(of("errors"), [(Level::Warn, "daemon_errors")]);
    assert!(r.findings.iter().any(|f| f.code == "daemon_errors" && f.detail.contains("1 error line") && f.detail.contains("PCS: timed out")));
    assert_eq!(of("fine"), []);
    assert_eq!(r.daemons.iter().find(|x| x["name"] == "fine").unwrap()["running"], true);
}

/// The relay's egress budget from its log: 80% or more sent today (a warning), so much that a
/// session's cap no longer fits (failing), yesterday's bytes not counted today.
#[test]
fn relay_budget_conditions() {
    let t = t("relay");
    let gib: u64 = 1 << 30;
    let now = now_ms();
    let log = |name: &str, spent: u64, t_ms: i64| {
        let p = t.dir.join(name);
        std::fs::write(
            &p,
            format!(
                "{{\"t\":{},\"event\":\"start\",\"egress_per_day\":{},\"session_cap\":{}}}\n{{\"t\":{t_ms},\"event\":\"spliced\",\"egress_spent_today\":{spent}}}\n",
                now - 3_600_000,
                4 * gib,
                256 << 20
            ),
        )
        .unwrap();
        DaemonWatch { name: name.into(), kind: DaemonKind::Relay, pid_file: None, log: Some(p), stale_s: None, expect: None }
    };
    let w = Watch {
        daemons: vec![
            log("calm", gib, now),
            log("busy", 3 * gib + gib / 4, now),
            log("spent", 4 * gib - (100 << 20), now),
            log("yesterday", 4 * gib, now - 86_400_000 * 2),
        ],
        ..Watch::default()
    };
    let r = t.look(&t.ctx(&w, &[]));
    let of = |n: &str| r.findings.iter().filter(|f| f.subject == format!("daemon {n}")).map(|f| (f.level, f.code)).collect::<Vec<_>>();
    assert_eq!(of("calm"), []);
    assert_eq!(of("busy"), [(Level::Warn, "relay_budget_low")]);
    assert_eq!(of("spent"), [(Level::Fail, "relay_budget_spent")]);
    assert_eq!(of("yesterday"), []);
    assert_eq!(r.daemons.iter().find(|x| x["name"] == "busy").unwrap()["relay"]["egress_spent_today"], 3 * gib + gib / 4);
}

/// An RPC endpoint that does not answer: failing, with the daemons still read.
#[test]
fn an_unread_chain_fails() {
    let t = t("unread");
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let ctx = t.ctx_at(&closed, &Watch::default(), &[]);
    let r = t.look(&ctx);
    assert_eq!(codes(&r, Level::Fail), ["chain_unread"], "{:#?}", r.findings);
}

/// `--watch --on-change`: the command runs when the verdict changes, with the look's JSON on its
/// stdin and the verdicts in its environment; not again while the verdict stays.
#[test]
fn on_change_runs_the_command_with_the_json() {
    let t = t("notify");
    let wallet = unique();
    t.set_lamports(wallet, 30_000_000);
    let w =
        Watch { wallets: vec![WalletWatch { name: "payer".into(), address: base58(&wallet), min_sol: 0.05, min_dregg: 0.0 }], ..Watch::default() };
    let ctx = t.ctx(&w, &[]);
    let r = t.look(&ctx);
    let out = t.dir.join("notified");
    let cmd = format!("{{ echo \"$PQTLSN_STATUS_PREVIOUS -> $PQTLSN_STATUS_VERDICT\"; echo \"$PQTLSN_STATUS_SUMMARY\"; cat; }} > {}", out.display());
    cli::status::notify(&cmd, &r, None).unwrap();
    let text = std::fs::read_to_string(&out).unwrap();
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("none -> warning"));
    assert!(lines.next().unwrap().starts_with("WARNING wallet_low wallet"));
    let json: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
    assert_eq!(json["verdict"], "warning");
    assert_eq!(json["exit"], 1);
    assert!(cli::status::notify("exit 3", &r, None).unwrap_err().contains("exited"));
}

/// A seat entry or prover section that writes a fee floor for ChaCha20-Poly1305 alone (the
/// unsuffixed key) and leaves its AES-128-GCM twin at stock: a warning naming both keys; writing
/// the twin too clears it.
#[test]
fn a_floor_written_for_one_suite_warns() {
    let t = t("floors");
    let s = unique();
    t.set(s, seat(&unique(), SLOT + 400_000_000, 10, 0));
    t.ctx(&Watch::default(), &[("one", s, None)]);
    let path = t.dir.join("profiles.toml");
    let base = std::fs::read_to_string(&path).unwrap();
    let with = |seat_keys: &str, prover: &str| {
        let text = base.replacen(&format!("account = \"{}\"", base58(&s)), &format!("account = \"{}\"\n{seat_keys}", base58(&s)), 1);
        std::fs::write(&path, format!("{text}\n[p.prover]\n{prover}\n")).unwrap();
        t.look_unprobed(&Ctx::load(&t.global()).unwrap())
    };
    let r = with("min_fee_checked = 0", "min_fee_per_response_kb = 1");
    let found: Vec<(&str, &str)> =
        r.findings.iter().filter(|f| f.code == "floors_one_suite").map(|f| (f.subject.as_str(), f.detail.as_str())).collect();
    assert_eq!(found.len(), 2, "{:#?}", r.findings);
    assert!(found[0].0 == "profile seats.one" && found[0].1.contains("min_fee_checked set, min_fee_checked_aes128 at the stock floor"), "{found:?}");
    assert!(found[1].0 == "profile prover" && found[1].1.contains("min_fee_per_response_kb_aes128"), "{found:?}");
    assert_eq!(r.verdict(), Level::Warn, "{:#?}", r.findings);
    let r = with("min_fee_checked = 0\nmin_fee_checked_aes128 = 0", "min_fee_per_response_kb = 1\nmin_fee_per_response_kb_aes128 = 1");
    assert_eq!(r.verdict(), Level::Ok, "{:#?}", r.findings);
}
