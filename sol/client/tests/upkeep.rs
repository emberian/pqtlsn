//! An attested seat's upkeep with nobody at the keyboard, its clock advanced over three weeks: the
//! test-root program in LiteSVM behind JSON-RPC (`common::rpc`), and the parts of `seat supervise`
//! that keep a seat registered, driven hour by hour on the chain's clock:
//!
//! * each identity's [`Registrar`] (`attested_seat`), registering a fresh quote at boot and
//!   every [`REFRESH_EVERY`], tried again an hour later when refused (the seat itself: every 20 s);
//! * the deployment's collateral [`Upkeep`] (`collateral`), the platform learnt from an identity's
//!   quote, fetching from a stand-in for Intel's PCS that issues the test PKI's collateral anew on
//!   each fetch (with 250 advisories, so its TCB info goes through the buffer as Intel's real one
//!   does) and is down for three and a half days;
//! * the deployment's [`Closer`], closing a replaced identity's seat and, after a reboot, the seats
//!   of the earlier boot;
//! * `pqtlsn-sol status` (`status::gather`) every hour.
//!
//! The timeline: boot, a first registration refused for want of collateral until the upkeep posts
//! it; a key replaced (a new identity, the old seat closed); a reboot (a new identity, the earlier
//! boot's seat closed); Intel's PCS down for three and a half days; the VM stopped for eight days
//! and booted again onto collateral too old to register against. The seat's attestation must never
//! lapse while it runs, the collateral never pass the program's seven days while a supervisor
//! runs, `status` must say `collateral_due` during the outage before anything is refused, and the
//! transactions of a steady day are counted for `docs/OPERATING.md`.
//!
//! ```text
//! (cd sol/program && cargo-build-sbf --arch v3 --sbf-out-dir ../target/deploy/attest-test --features attest-test-root)
//! (cd sol && cargo test -p pqtlsn-sol-client --test upkeep -- --nocapture)
//! ```

mod common;

use common::rpc::{Validator, GENESIS};
use common::*;
use pqtlsn_attest::test_pki;
use pqtlsn_sol_client::attested_seat::{Closer, Closing, Owner, QuoteDevice, Registrar, REFRESH_EVERY};
use pqtlsn_sol_client::collateral::{self, Round, Upkeep};
use pqtlsn_sol_client::ctx::{Ctx, Global};
use pqtlsn_sol_client::net::Chain;
use pqtlsn_sol_client::seat_host::Log;
use pqtlsn_sol_client::status::{self, Level, Opts};
use pqtlsn_sol_client::Ix;
use pqtlsn_sol_seat::chain::{base58, base58_decode};
use pqtlsn_sol_seat::soltx::Keypair;
use pqtlsn_sol_wire::account::seat as st;
use pqtlsn_sol_wire::attest as wa;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const HOUR: i64 = 3600;
const DAY: i64 = 86_400;
/// The chain at the start: Unix time and slot; an hour is 9,000 slots (400 ms).
const T0: i64 = 1_797_000_000;
const S0: u64 = 400_000_000;
const SLOTS_AN_HOUR: u64 = 9_000;
/// When the quote device's PCK certificates were issued: valid for 30 days from there.
const CERTS: i64 = T0 - DAY;

fn addr(s: &str) -> Address {
    base58_decode(s).and_then(|b| b.try_into().ok()).expect("an address")
}

/// The seat's owner: its keypair is in the TD (the host gave it), so the seat registers itself
/// and the closer closes.
fn owner_key() -> Keypair {
    Keypair::from_seed(&[0x11; 32])
}

/// The quote device of the test platform: the test PKI's quotes over whatever report data.
struct TestPlatform;

impl QuoteDevice for TestPlatform {
    fn name(&self) -> &'static str {
        "test platform (test_pki root)"
    }

    fn root_key(&self) -> [u8; 64] {
        pqtlsn_attest::TEST_ROOT_KEY
    }

    fn quote(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, String> {
        Ok(test_pki::make(&test_pki::Spec { report_data: *report_data, issued: CERTS, ..test_pki::Spec::default() }).0)
    }
}

/// The cluster, its clock, and what the run counted.
struct Run {
    v: Arc<Validator>,
    chain: Arc<Chain>,
    ctx: Ctx,
    ix: Ix,
    owner: Address,
    payer: Arc<Keypair>,
    unix: i64,
    slot: u64,
    lines: Arc<Mutex<Vec<String>>>,
    log: Log,
}

impl Run {
    fn new() -> Self {
        let program = addr(pqtlsn_sol_wire::cluster::TEST_ROOT_PROGRAM);
        let so = std::env::var_os("SOL_PQTLSN_SO_ATTEST_TEST")
            .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_program_attest_test.so"), PathBuf::from);
        let v = Validator::at(program, so);
        let rpc = v.serve();
        let (owner, payer) = (owner_key(), Keypair::from_seed(&[0x22; 32]));
        for k in [&owner, &payer] {
            v.svm.lock().unwrap().airdrop(&k.address(), 100_000_000_000).unwrap();
        }
        let mint = addr(pqtlsn_sol_wire::cluster::DEVNET.mint);
        let builder = addr(pqtlsn_sol_wire::account::request::BUILDER_OWNER_MAINNET);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("upkeep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let profiles = dir.join("profiles.toml");
        std::fs::write(
            &profiles,
            format!(
                "default = \"p\"\n[p]\ncluster = \"local\"\nrpc = [\"{rpc}\"]\ngenesis = \"{}\"\ncommitment = \"confirmed\"\nmint = \"{}\"\nbuilder = \"{}\"\nprograms = {{ base = \"{}\" }}\n[p.status]\nowners = [\"{}\"]\n",
                base58(&GENESIS),
                base58(&mint),
                base58(&builder),
                base58(&program),
                base58(&owner.address())
            ),
        )
        .unwrap();
        let ctx = Ctx::load(&Global { profiles: Some(profiles), ..Global::default() }).unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let l2 = lines.clone();
        let log: Log = Arc::new(move |l: &str| l2.lock().unwrap().push(l.to_string()));
        let mut r = Self {
            v,
            chain: ctx.chain.clone(),
            ctx,
            ix: Ix::new(program, mint, builder),
            owner: owner.address(),
            payer: Arc::new(payer),
            unix: T0,
            slot: S0,
            lines,
            log,
        };
        r.set_clock();
        r
    }

    /// The clock and the `SlotHashes` sysvar at the run's time.
    fn set_clock(&mut self) {
        let mut svm = self.v.svm.lock().unwrap();
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = self.slot;
        clock.unix_timestamp = self.unix;
        svm.set_sysvar(&clock);
        let hash = |slot: u64| pqtlsn_attest::Sha256::hashv(&pqtlsn_attest::host::HostSha, &[b"upkeep slot", &slot.to_le_bytes()]);
        let mut data = 8u64.to_le_bytes().to_vec();
        for s in (self.slot - 7..=self.slot).rev() {
            data.extend(s.to_le_bytes());
            data.extend(hash(s));
        }
        data.resize(20_488, 0);
        svm.set_account(wa::SLOT_HASHES, account(&addr("Sysvar1111111111111111111111111111111111111"), 1, data)).unwrap();
    }

    fn advance(&mut self, secs: i64) {
        self.unix += secs;
        self.slot += u64::try_from(secs).unwrap() * SLOTS_AN_HOUR / 3600;
        self.set_clock();
    }

    /// A new identity at `endpoint`: fresh keys, its seat address, its registrar.
    fn identity(&self, n: u8, endpoint: &str) -> Ident {
        let (pk, link) = ([n; 40], [n.wrapping_add(100); 32]);
        let expiry = self.slot + 17_280_000;
        let seat = self.ix.pdas.seat(&self.owner, &GENESIS, &pk, pqtlsn_sol_wire::jorts::SEAT_HEIGHT as u8, expiry, &link);
        let r = Registrar::new(
            self.ix,
            GENESIS,
            pk,
            link,
            expiry,
            seat,
            self.chain.clone(),
            Box::new(TestPlatform),
            Owner::Key(owner_key()),
            self.payer.clone(),
            endpoint.into(),
            self.log.clone(),
        );
        Ident { r, seat, next: self.unix, registered: false, refused: Vec::new() }
    }

    fn closer(&self, endpoints: &[&str]) -> Closer {
        Closer::new(
            self.chain.clone(),
            self.ix,
            Owner::Key(owner_key()),
            Keypair::from_seed(&[0x22; 32]),
            endpoints.iter().map(|e| (*e).to_string()).collect(),
            self.log.clone(),
        )
    }

    fn seat_data(&self, seat: &Address) -> Option<Vec<u8>> {
        self.v.data(seat)
    }

    fn attested_until(&self, seat: &Address) -> i64 {
        self.seat_data(seat).map_or(0, |d| i64::from(u32::from_le_bytes(d[st::ATTESTED_UNTIL..st::ATTESTED_UNTIL + 4].try_into().unwrap())))
    }

    fn status(&self) -> status::Report {
        status::gather(&self.ctx, &self.ctx.profile.status.clone().unwrap_or_default(), &Opts { probe: false, history: false, ..Opts::default() })
    }

    fn count(&self, ev: &str) -> usize {
        self.lines.lock().unwrap().iter().filter(|l| l.contains(&format!("\"ev\":\"{ev}\""))).count()
    }
}

/// One identity's process: its registrar, its seat, when it tries next.
struct Ident {
    r: Registrar,
    seat: Address,
    next: i64,
    registered: bool,
    /// Each refused registration: the hour's Unix time and the program's reason.
    refused: Vec<(i64, String)>,
}

impl Ident {
    /// What the seat's registration loop does by `now`: a fresh quote at boot and every
    /// [`REFRESH_EVERY`] after one lands, again an hour later after a refusal.
    fn tick(&mut self, now: i64) {
        if now < self.next {
            return;
        }
        match self.r.attempt(!self.registered) {
            Ok(()) => {
                self.r.note_valid_until();
                self.registered = true;
                self.next = now + REFRESH_EVERY.as_secs() as i64;
            }
            Err(e) => {
                self.refused.push((now, e));
                self.next = now + HOUR;
            }
        }
    }
}

/// The supervisor of one boot: its identity, its collateral upkeep, its closer.
struct Boot {
    id: Ident,
    upkeep: Upkeep,
    closer: Closer,
    retired: Vec<Address>,
}

/// The kinds of transaction counted, by the program instruction they carry.
fn kind(m: &common::rpc::Metered) -> &'static str {
    let tags: Vec<u8> = m.ixs.iter().filter_map(|i| i.data.first().copied()).collect();
    if tags.contains(&wa::REGISTER_ATTESTED_SEAT) {
        "registration"
    } else if tags.iter().any(|t| {
        [
            wa::POST_TDX_CA,
            wa::POST_TDX_CRL,
            wa::POST_TDX_TCB_INFO,
            wa::POST_TDX_QE_IDENTITY,
            wa::TDX_BUFFER_WRITE,
            wa::TDX_BUFFER_POST,
            wa::TDX_BUFFER_CLOSE,
        ]
        .contains(t)
    }) {
        "collateral"
    } else {
        "close"
    }
}

#[test]
fn an_attested_seat_stays_registered_with_nobody_at_the_keyboard() {
    let mut run = Run::new();
    let outage = Arc::new(AtomicBool::new(false));
    let fetches = Arc::new(Mutex::new(0usize));
    // Intel's root CRL changes about once a year: the first one stays.
    let root_crl: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let pcs = {
        let (outage, fetches, root_crl) = (outage.clone(), fetches.clone(), root_crl.clone());
        move || -> collateral::Fetch {
            let (outage, fetches, root_crl) = (outage.clone(), fetches.clone(), root_crl.clone());
            Box::new(move |fmspc: &[u8; 6], _ca, now: i64| {
                *fetches.lock().unwrap() += 1;
                if outage.load(Ordering::SeqCst) {
                    return Err("https://api.trustedservices.intel.com/...: Connection timed out".into());
                }
                assert_eq!(*fmspc, test_pki::FMSPC, "the platform the quote names");
                let (_, mut c) = test_pki::make(&test_pki::Spec { issued: now - 60, tcb_advisories: 250, ..test_pki::Spec::default() });
                let mut held = root_crl.lock().unwrap();
                c.root_ca_crl = held.get_or_insert_with(|| c.root_ca_crl.clone()).clone();
                Ok(c)
            })
        }
    };
    let boot = |run: &Run, n: u8| {
        let id = run.identity(n, "seat.example:47910");
        let mut upkeep = Upkeep::new(pqtlsn_attest::TEST_ROOT_KEY, pcs());
        // The platform, from the identity's quote line.
        let quote = TestPlatform.quote(&[0; 64]).unwrap();
        assert!(upkeep.learn(&quote).is_some());
        let closer = run.closer(&["seat.example:47910"]);
        Boot { id, upkeep, closer, retired: Vec::new() }
    };
    let mut b = Some(boot(&run, 1));
    let mut seats = vec![b.as_ref().unwrap().id.seat];
    let (mut warned_before_refusal, mut lapsed_hours, mut stale_hours) = (false, 0, 0);
    let mut backoff = Vec::new();
    let mut steady = (0usize, 0usize); // index range into the landed transactions of hours 12 to 84
    let mut refused_before_outage = 0;
    let mut refusals: Vec<(i64, String)> = Vec::new();
    let mut refused_after_boot = Vec::new();
    for hour in 0..(21 * 24) {
        let day = hour / 24;
        match hour {
            // Hours 12 to 84, three steady days, counted.
            12 => steady.0 = run.v.asked.lock().unwrap().len(),
            // Day 3.5: the identity's key serves no more; a successor with fresh keys starts.
            84 => {
                steady.1 = run.v.asked.lock().unwrap().len();
                let bt = b.as_mut().unwrap();
                bt.retired.push(bt.id.seat);
                bt.id = run.identity(2, "seat.example:47910");
                seats.push(bt.id.seat);
            }
            // Day 6: the VM reboots: every key is gone; the new boot's closer finds the old seats.
            144 => {
                b = Some(boot(&run, 3));
                seats.push(b.as_ref().unwrap().id.seat);
            }
            // Day 7 to 10.5: Intel's PCS does not answer.
            168 => {
                outage.store(true, Ordering::SeqCst);
                refused_before_outage = refusals.len();
            }
            252 => outage.store(false, Ordering::SeqCst),
            // Day 11: the VM is stopped; day 19: booted again.
            264 => b = None,
            456 => {
                b = Some(boot(&run, 4));
                seats.push(b.as_ref().unwrap().id.seat);
            }
            _ => {}
        }
        if let Some(bt) = b.as_mut() {
            let booted = hour == 144 || hour == 456;
            if booted {
                // The seats of the earlier boot, registered at this boot's endpoint before it began.
                bt.retired.extend(bt.closer.earlier(run.unix).unwrap());
            }
            let was = bt.id.registered;
            bt.id.tick(run.unix);
            if !bt.id.registered {
                refused_after_boot.push(hour);
            }
            if bt.upkeep.due(run.unix) {
                if let Round::Failed(_) = bt.upkeep.round(&run.chain, &run.payer, run.unix, &run.log) {
                    backoff.push(bt.upkeep.next() - run.unix);
                }
            }
            // A registration refused at boot is tried again at once once the collateral is posted
            // (the seat retries every 20 s).
            if !bt.id.registered && !was {
                bt.id.next = run.unix;
                bt.id.tick(run.unix);
            }
            bt.retired.retain(|s| !matches!(bt.closer.close(s), Ok(Closing::Closed(_) | Closing::Gone)));
            // While a supervisor runs: the current seat's attestation counts, the collateral is in
            // the program's window, and status says so.
            let r = run.status();
            if bt.id.registered {
                if run.attested_until(&bt.id.seat) <= run.unix {
                    lapsed_hours += 1;
                }
                if r.findings.iter().any(|f| f.code == "collateral_stale") {
                    stale_hours += 1;
                }
                assert_ne!(r.verdict(), Level::Fail, "day {day} hour {hour}: {:#?}", r.findings);
            }
            refusals.append(&mut bt.id.refused);
            if outage.load(Ordering::SeqCst) && r.findings.iter().any(|f| f.code == "collateral_due") && refusals.len() == refused_before_outage {
                warned_before_refusal = true;
            }
        }
        run.advance(HOUR);
    }
    let landed = run.v.asked.lock().unwrap().clone();
    let days = &landed[steady.0..steady.1];
    let per = |k: &str| {
        let t: Vec<_> = days.iter().filter(|m| kind(m) == k).collect();
        (t.len(), t.iter().map(|m| u64::from(m.limit)).sum::<u64>(), t.iter().map(|m| m.used).sum::<u64>())
    };
    let (reg, col) = (per("registration"), per("collateral"));
    println!(
        "steady hours 12-84 (72 h): registrations {} tx ({} CU asked, {} used); collateral {} tx ({} CU asked, {} used)",
        reg.0, reg.1, reg.2, col.0, col.1, col.2
    );
    println!("fetches {}, backoff waits {backoff:?}", fetches.lock().unwrap());
    println!("hours without a registration after a boot: {refused_after_boot:?}");
    println!(
        "events: collateral_kept {}, collateral_unfetched {}, seat_closed {}",
        run.count("collateral_kept"),
        run.count("collateral_unfetched"),
        run.count("seat_closed")
    );
    for (t, e) in &refusals {
        println!("refused at day {:.2}: {e}", (t - T0) as f64 / DAY as f64);
    }

    assert_eq!(lapsed_hours, 0, "the attestation never lapsed while a supervisor ran");
    assert_eq!(stale_hours, 0, "the collateral never passed seven days while a supervisor ran");
    assert!(warned_before_refusal, "status said collateral_due during the outage before any registration was refused");
    // Every retired seat closed: the replaced key's at once, the earlier boots' at the next boot.
    for s in &seats[..seats.len() - 1] {
        assert!(run.seat_data(s).is_none(), "seat {} closed", base58(s));
    }
    assert!(run.seat_data(seats.last().unwrap()).is_some());
    // The PCS outage was retried with a doubling wait, capped at an hour.
    assert_eq!(&backoff[..2], &[60, 120]);
    assert!(backoff.iter().all(|w| *w <= 3600) && backoff.contains(&3600));
    // Steady state: a renewal every 12 hours (6 in 72 h) and one collateral round in three days.
    assert_eq!(reg.0, 6, "renewals in 72 hours");
    // Refused only at the two boots that met no collateral (day 0) and collateral eight days stale
    // (day 19), and registered within the same hour once the upkeep had posted.
    assert_eq!(refused_after_boot, [0, 456]);
    assert_eq!(refusals.iter().map(|(t, _)| (t - T0) / HOUR).collect::<Vec<_>>(), [0, 456]);
    assert_eq!(run.count("collateral_unfetched"), 84, "the outage's 84 hours, each tried and logged");
}
