//! The lockfile attestation (`sol/lockfile`) with the registry sentry (`sol/sentry`) in LiteSVM:
//! both programs built for SBF v3 against the base program id `[0x9d; 32]`
//! (`SOL_PQTLSN_BASE_PROGRAM=BcGQUH7bqpdZuDGgUuDFgSAmKw2bjynjj4e29g34JJdz cargo-build-sbf --arch v3
//! --sbf-out-dir ../target/deploy/litesvm` in each, as `.github/workflows/ci.yml` builds them), a
//! DREGG-shaped mint, and FULFILLED sol-pqtlsn request accounts placed at their addresses (a
//! crates.io reading's, an OSV batch reading's), with the base program's attestation records of
//! attested seats placed beside them (the sentry's reading checks are its own tests'; what is
//! tested here is what the readings do to an attestation, who is paid, and what rent stays). The
//! subject is this repository's example consumer, loaded as an upgradeable program.

mod common;

use common::*;
use litesvm::LiteSVM;
use pqtlsn_crypto::hex;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_lockfile_attestation::{self as la, layout as L, View};
use pqtlsn_registry_sentry as rs;
use pqtlsn_sol_client::lockfile::{self as lf, AttIx, Entry, FlagReading, Lock};
use pqtlsn_sol_client::sentry::{Lists, SentryIx};
use pqtlsn_sol_client::{pda, program_data, token, DREGG_MINT_MAINNET, SYSTEM, TOKEN_2022};
use pqtlsn_sol_extract::{TYPE_BOOL, TYPE_LIST, TYPE_STRING};
use pqtlsn_sol_seat::soltx;
use pqtlsn_sol_wire::accept::Floors;
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::attest::{appraisal as ap, INTEL_ROOT, MEASUREMENT_VERSION, TEE_TDX};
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
/// The seat image both sentries accept attested seats by (on [`ON_PLATFORM`]).
const IMAGE: [u8; 32] = [0x6d; 32];
/// The platform the attested seats here run on (`appraisal::PLATFORM`).
const ON_PLATFORM: [u8; 32] = [0x7a; 32];
/// The floors they take it at: evaluation 17 or later, SWHardeningNeeded included.
const FLOORS: Floors = Floors { max_status: 1, min_tcb_eval: 17, min_tcb_date: 0 };

/// Program `name` as built above, from `sol/target/deploy/litesvm` or the directory
/// `PQTLSN_LITESVM_DIR` names (builds of the same tree made elsewhere).
fn so(name: &str) -> PathBuf {
    std::env::var_os("PQTLSN_LITESVM_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/litesvm"), PathBuf::from)
        .join(format!("{name}.so"))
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
    /// The appraisal of each attested seat, which `Commit` copies into its requests.
    appraisals: std::collections::HashMap<Address, [u8; ap::LEN]>,
    listed: usize,
    /// The images an attestation `attest` creates accepts beside the listed seats (on
    /// [`ON_PLATFORM`]).
    images: Vec<[u8; 32]>,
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
    lock_of(vec![entry("anyhow", "1.0.93", 0xa1), entry("log", "0.4.10", 0xb2), entry("serde", "1.0.215", 0xc3)])
}

/// A lock of `entries`, the closure of `my-program`.
fn lock_of(entries: Vec<Entry>) -> Lock {
    Lock { root: "my-program".into(), entries, sha256: [0x55; 32], ..Lock::default() }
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
            att_ix: AttIx { program: lockfile_program, mint },
            admin,
            payer,
            payer_token,
            subject,
            seats,
            appraisals: std::collections::HashMap::new(),
            listed: 3,
            images: vec![],
            provers: vec![],
            prover: None,
            nonce: 1,
            osv_sentry: [0; 32],
            watch: lf::Watch::default(),
        };
        // Both sentries accept the three seats by address, and any attested seat running IMAGE on
        // ON_PLATFORM.
        let lists = Lists { seats: w.seats.clone(), images: vec![IMAGE], platforms: vec![ON_PLATFORM], floors: FLOORS, provers: vec![] };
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

    /// The one response of the single request `req`, as `Record`, `Fill` and `Flag` name it.
    fn at(&self, req: Address) -> pqtlsn_sol_client::sentry::At {
        pqtlsn_sol_client::sentry::At::of_single(&self.sol, &req, &self.svm.get_account(&req).unwrap().data)
            .unwrap_or_else(|| pqtlsn_sol_client::sentry::At::single([0; 32], req))
    }

    fn sentry_ix(&self) -> SentryIx {
        SentryIx { program: self.sentry_program }
    }

    /// A new seat nobody lists, attested: running `image` on [`ON_PLATFORM`], appraised at
    /// evaluation `eval`, under Intel's root (the root of a base program at any id but the
    /// test-root one), on a machine of its own (its address stands for its PPID hash). Its
    /// requests carry that appraisal, as `Commit` copies it (`rq::APPRAISAL`). Its index in `seats`.
    fn attested_seat(&mut self, image: [u8; 32], eval: u32) -> usize {
        let seat = unique();
        let mut a = [0u8; ap::LEN];
        a[ap::TEE] = TEE_TDX;
        a[ap::MEASUREMENT_VERSION] = MEASUREMENT_VERSION;
        a[ap::IMAGE..ap::IMAGE + 32].copy_from_slice(&image);
        a[ap::PLATFORM..ap::PLATFORM + 32].copy_from_slice(&ON_PLATFORM);
        a[ap::ROOT..ap::ROOT + 32].copy_from_slice(&INTEL_ROOT);
        a[ap::TCB_EVAL..ap::TCB_EVAL + 4].copy_from_slice(&eval.to_le_bytes());
        a[ap::PPID_HASH..ap::PPID_HASH + 32].copy_from_slice(&seat);
        self.appraisals.insert(seat, a);
        self.seats.push(seat);
        self.seats.len() - 1
    }

    /// Request bytes `d` served by seat `seat` (an index): its serving seat and the appraisal
    /// `Commit` copies (zero for a seat that is not attested).
    fn served_by(&self, d: &mut [u8], seat: usize) {
        let s = self.seats[seat];
        d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&s);
        d[rq::APPRAISAL..rq::APPRAISAL + ap::LEN].copy_from_slice(&self.appraisals.get(&s).copied().unwrap_or([0; ap::LEN]));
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
    /// `requester`, with its `yanked` value and server date, at its request address; the address.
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
        // One request, its one response read whole: its entry after the result rows.
        let entry = results + (n - 1) * rq::RESULT_ROW_LEN;
        let mut d = vec![0u8; entry + rq::ENTRY_LEN];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::FULFILLED;
        d[rq::BUMP] = bump;
        d[rq::N_QUERIES] = n as u8;
        d[rq::N_REQUESTS] = 1;
        d[rq::RESPONSES] = 1;
        d[entry + rq::ENTRY_FLAGS] = rq::ENTRY_WHOLE;
        d[entry + rq::ENTRY_DATE..entry + rq::ENTRY_DATE + 8].copy_from_slice(&date.to_le_bytes());
        d[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(requester);
        d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&self.prover.unwrap_or(*requester));
        self.served_by(&mut d, seat);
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

    /// A crates.io batch: one request of the list `names` (crate, version, checksum), FULFILLED by
    /// seat `seat` for `requester` at `date`, every response whole, response 0's values in the
    /// request account and the later ones in its results account (the base program's, at its
    /// address). The request, its per-request template digests, and the results account.
    fn fulfilled_list(&mut self, names: &[(&str, &str, [u8; 32])], seat: usize, requester: &Address, date: u64) -> (Address, Vec<[u8; 32]>, Address) {
        self.nonce += 1;
        let nonce = self.nonce;
        let (addr, bump) =
            soltx::find_program_address(&[pqtlsn_sol_wire::account::REQUEST_SEED, requester, &nonce.to_le_bytes()], &self.sol).unwrap();
        let (q, n_q, n) = (rs::queries(rs::SOURCE_CRATES_IO).unwrap(), rs::N_QUERIES, names.len());
        let rows = rq::HEAD_LEN + n_q * rq::QUERY_STRIDE;
        let entries = rows + (n_q - 1) * rq::RESULT_ROW_LEN;
        let mut d = vec![0u8; entries + n * rq::ENTRY_LEN];
        let mut r = vec![0u8; rq::results_len(n, n_q)];
        r[..32].copy_from_slice(&addr);
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::FULFILLED;
        d[rq::BUMP] = bump;
        d[rq::N_QUERIES] = n_q as u8;
        d[rq::N_REQUESTS] = n as u8;
        d[rq::RESPONSES] = n as u8;
        d[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(requester);
        d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&self.prover.unwrap_or(*requester));
        self.served_by(&mut d, seat);
        d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&pqtlsn_wire::digest::server_id(&Keccak256, HOST, &SPKI).unwrap());
        // The list a keeper's session sends, built by the keeper's own code (`Request::templates`
        // of its requests: every one before the last without `Connection: close`), and the digests
        // it names each response by: what the request's template is made of.
        let pairs: Vec<(String, String)> = names.iter().map(|(k, v, _)| (k.to_string(), v.to_string())).collect();
        let requests = pqtlsn_sol_client::cli::sentry::version_requests(std::str::from_utf8(HOST).unwrap(), &pairs).unwrap();
        let (_, digests, list) = pqtlsn_cli::notarize::Request::templates(&requests).unwrap();
        assert_eq!(
            pqtlsn_sol_client::cli::sentry::list_templates(HOST, &pairs).unwrap(),
            digests,
            "the keeper names each response by the session's own digest"
        );
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&list);
        d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
        d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].copy_from_slice(&999u64.to_le_bytes());
        for (k, qk) in q.iter().enumerate() {
            d[rq::QUERY + k * rq::QUERY_STRIDE..rq::QUERY + k * rq::QUERY_STRIDE + rq::QUERY_SIZE].copy_from_slice(qk);
        }
        d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(rows as u32).to_le_bytes());
        for (i, (krate, version, checksum)) in names.iter().enumerate() {
            let sum = hex(checksum);
            let vals: [(&[u8], u8); 5] = [
                (krate.as_bytes(), TYPE_STRING),
                (version.as_bytes(), TYPE_STRING),
                (sum.as_bytes(), TYPE_STRING),
                (CREATED, TYPE_STRING),
                (b"false", TYPE_BOOL),
            ];
            for (k, (v, kind)) in vals.iter().enumerate() {
                let (b, at) = match (i, k) {
                    (0, 0) => {
                        d[rq::RESULT_KIND] = *kind;
                        d[rq::RESULT_LEN] = v.len() as u8;
                        d[rq::RESULT_VALUE..rq::RESULT_VALUE + v.len()].copy_from_slice(v);
                        continue;
                    }
                    (0, k) => (&mut d, rows + (k - 1) * rq::RESULT_ROW_LEN),
                    (i, k) => (&mut r, rq::RESULTS_HEAD + ((i - 1) * n_q + k) * rq::RESULT_ROW_LEN),
                };
                b[at + 4] = *kind;
                b[at + 5] = v.len() as u8;
                b[at + 8..at + 8 + v.len()].copy_from_slice(v);
            }
            let e = entries + i * rq::ENTRY_LEN;
            d[e + rq::ENTRY_FLAGS] = rq::ENTRY_WHOLE;
            d[e + rq::ENTRY_DATE..e + rq::ENTRY_DATE + 8].copy_from_slice(&date.to_le_bytes());
        }
        let results = pqtlsn_sol_client::Pdas { program: self.sol }.results(requester, &addr);
        self.svm.set_account(addr, account(&self.sol, 10_000_000, d)).unwrap();
        self.svm.set_account(results, account(&self.sol, 10_000_000, r)).unwrap();
        (addr, digests, results)
    }

    /// An OSV batch reading of entries `names` (an attestation's, in order) by seat `seat`, asked
    /// for by `requester`, at `date`, read in one list query: FULFILLED naming `hits` (result index,
    /// first advisory id); the address.
    fn batch(&mut self, names: &[(&str, &str)], hits: &[(u16, &[u8])], seat: usize, requester: &Address, date: u64) -> Address {
        self.nonce += 1;
        let nonce = self.nonce;
        let (addr, bump) =
            soltx::find_program_address(&[pqtlsn_sol_wire::account::REQUEST_SEED, requester, &nonce.to_le_bytes()], &self.sol).unwrap();
        let results = rq::HEAD_LEN + rq::QUERY_STRIDE;
        let mut d = vec![0u8; results];
        d[..8].copy_from_slice(&rq::MAGIC);
        d[rq::STATE] = rq::FULFILLED;
        d[rq::BUMP] = bump;
        d[rq::N_QUERIES] = 1;
        d[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(requester);
        d[rq::SUBMITTER..rq::SUBMITTER + 32].copy_from_slice(&self.prover.unwrap_or(*requester));
        self.served_by(&mut d, seat);
        let sid = pqtlsn_wire::digest::server_id(&Keccak256, OSV_HOST, &OSV_SPKI).unwrap();
        d[rq::SERVER_ID..rq::SERVER_ID + 32].copy_from_slice(&sid);
        let owned: Vec<(String, String)> = names.iter().map(|(c, v)| (c.to_string(), v.to_string())).collect();
        let t = pqtlsn_sol_client::cli::sentry::batch_template(OSV_HOST, &owned).unwrap();
        d[rq::TEMPLATE..rq::TEMPLATE + 32].copy_from_slice(&t);
        d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
        d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].copy_from_slice(&999u64.to_le_bytes());
        d[rq::QUERY..rq::QUERY + rq::QUERY_SIZE].copy_from_slice(&rs::osv_batch_query(0, names.len() as u16).unwrap());
        d[rq::RESULTS..rq::RESULTS + 4].copy_from_slice(&(results as u32).to_le_bytes());
        let mut out = (names.len() as u16).to_le_bytes().to_vec();
        for (ix, id) in hits {
            out.extend(ix.to_le_bytes());
            out.push(id.len() as u8);
            out.extend(*id);
        }
        d[rq::RESULT_KIND] = TYPE_LIST;
        d[rq::RESULT_LEN] = out.len() as u8;
        d[rq::RESULT_VALUE..rq::RESULT_VALUE + out.len()].copy_from_slice(&out);
        self.svm.set_account(addr, account(&self.sol, 10_000_000, d)).unwrap();
        addr
    }

    /// A batch reading of every entry of [`lock3`].
    fn batch3(&mut self, hits: &[(u16, &[u8])], seat: usize, requester: &Address, date: u64) -> Address {
        self.batch(&[("anyhow", "1.0.93"), ("log", "0.4.10"), ("serde", "1.0.215")], hits, seat, requester, date)
    }

    /// `Flag` sent by a stranger, paying `tokens` if it confirms; an advisory's batch reading covers
    /// lock3's three entries.
    fn flag(&mut self, att: Address, index: u16, kind: u8, request: Address, tokens: &[Address]) -> Result<u64, String> {
        let stranger = Keypair::new();
        self.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
        let source = if kind == la::ADVISORY { self.osv_sentry } else { self.sentry };
        let at = self.at(request);
        let reading = if kind == la::ADVISORY { FlagReading::Advisory { first: 0, n: 3 } } else { FlagReading::Yank(&at) };
        self.send(&[self.att_ix.flag(stranger.pubkey(), att, self.made(&att), index, kind, source, request, reading, tokens)], &stranger, &[])
    }

    /// The created slot of the attestation at `att` (`layout::CREATED_SLOT`): its flags' seeds hold it.
    fn made(&self, att: &Address) -> u64 {
        View::new(&self.view(att)).unwrap().u64(L::CREATED_SLOT)
    }

    /// `Sweep` of lock3's three entries with the batch reading `request`, sent by a stranger.
    fn sweep(&mut self, att: Address, request: Address) -> Result<u64, String> {
        let stranger = Keypair::new();
        self.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
        self.send(&[self.att_ix.sweep(stranger.pubkey(), att, self.osv_sentry, request, 0, 3)], &stranger, &[])
    }

    /// A FULFILLED crates.io reading of (crate, version) by `seat`, asked for by `requester`, recorded
    /// in its artifact (tracked first if new), `keeper` sending and paying; the request's address
    /// (open: what `Fill` reads).
    fn record(
        &mut self,
        keeper: &Keypair,
        krate: &str,
        version: &str,
        seat: usize,
        checksum: &[u8; 32],
        requester: &Address,
    ) -> Result<Address, String> {
        self.record_y(keeper, krate, version, seat, checksum, requester, b"false")
    }

    /// [`Self::record`] with its `yanked` value.
    #[allow(clippy::too_many_arguments)]
    fn record_y(
        &mut self,
        keeper: &Keypair,
        krate: &str,
        version: &str,
        seat: usize,
        checksum: &[u8; 32],
        requester: &Address,
        yanked: &[u8],
    ) -> Result<Address, String> {
        self.track(krate, version);
        let req = self.fulfilled_y(krate, version, seat, checksum, requester, yanked, NOW as u64 - 5);
        let art = self.artifact(krate, version);
        let ix = self.sentry_ix().record(keeper.pubkey(), self.sentry, art, req, &self.at(req));
        let cu = self.send(&[ix], keeper, &[])?;
        println!("record {cu} CU");
        Ok(req)
    }

    /// Create and post `lock`, the payer signing as the subject's upgrade authority when `signed`.
    fn attest(&mut self, lock: &Lock, quorum: u8, signed: bool) -> Result<Address, String> {
        self.attest_at(&Keypair::new(), lock, quorum, signed)
    }

    /// [`Self::attest`] at the address of the key pair `att`.
    fn attest_at(&mut self, att: &Keypair, lock: &Lock, quorum: u8, signed: bool) -> Result<Address, String> {
        let lists = Lists {
            seats: self.seats[..self.listed.min(self.seats.len())].to_vec(),
            images: self.images.clone(),
            platforms: if self.images.is_empty() { vec![] } else { vec![ON_PLATFORM] },
            floors: FLOORS,
            provers: self.provers.clone(),
        };
        let len = AttIx::account_len(lock, quorum, &lists)?;
        let lamports = self.svm.minimum_balance_for_rent_exemption(len);
        let p = self.payer.pubkey();
        let mut alloc = vec![0u8; 4];
        alloc.extend(lamports.to_le_bytes());
        alloc.extend((len as u64).to_le_bytes());
        alloc.extend(self.att_ix.program);
        let create_account =
            Instruction { program: SYSTEM, accounts: vec![AccountMeta::writable_signer(p), AccountMeta::writable_signer(att.pubkey())], data: alloc };
        let terms = lf::Terms { subject: self.subject, quorum, lists: &lists, bounty: BOUNTY, deadline_slots: DEADLINE, watch: self.watch };
        let create = self.att_ix.create(p, att.pubkey(), self.sentry, program_data(&self.subject), signed.then_some(p), &terms, lock)?;
        let payer = self.payer.insecure_clone();
        let create_cu = self.send(&[create_account, create], &payer, &[att])?;
        let mut post_cu = 0;
        for b in self.post_batches(lock, &att.pubkey()) {
            post_cu = post_cu.max(self.send_v1(&[self.att_ix.post(p, att.pubkey(), &b)], &payer)?);
        }
        println!("create {create_cu} CU, post at most {post_cu} CU");
        Ok(att.pubkey())
    }

    /// `lock`'s `Post` data in batches as the client sends them on a cluster of v1 transactions:
    /// as many entries as one 4,096-B transaction holds ([`lf::post_room`]).
    fn post_batches(&self, lock: &Lock, att: &Address) -> Vec<Vec<u8>> {
        let p = self.payer.pubkey();
        let room = lf::post_room(|n| v1_tx(&[self.att_ix.post(p, *att, &vec![0; n])], &[&self.payer], self.svm.latest_blockhash()).is_ok());
        lock.post_batches(room)
    }

    /// A v1 transaction of `ixs`, `fee_payer` paying.
    fn send_v1(&mut self, ixs: &[Instruction], fee_payer: &Keypair) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let tx = v1_tx(ixs, &[fee_payer], self.svm.latest_blockhash())?;
        self.svm.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|e| format!("{:?} {}", e.err, e.meta.logs.join("\n")))
    }

    /// `Fill {index}` with the open reading `request`, a stranger sending.
    fn fill(&mut self, att: Address, request: Address, requester_token: Address, index: u16) -> Result<u64, String> {
        let stranger = Keypair::new();
        self.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
        self.send(&[self.att_ix.fill(att, self.sentry, request, requester_token, index, &self.at(request))], &stranger, &[])
    }

    /// `Reuse {index}` of the artifact of (crate, version), its first or latest reading.
    fn reuse(&mut self, att: Address, krate: &str, version: &str, index: u16, latest: bool) -> Result<u64, String> {
        let stranger = Keypair::new();
        self.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
        let art = self.artifact(krate, version);
        self.send(&[self.att_ix.reuse(att, art, index, latest)], &stranger, &[])
    }

    fn seal(&mut self, att: Address) -> Result<u64, String> {
        let payer = self.payer.insecure_clone();
        self.send(&[self.att_ix.seal(payer.pubkey(), att, self.payer_token)], &payer, &[])
    }

    fn view(&self, att: &Address) -> Vec<u8> {
        self.svm.get_account(att).unwrap().data
    }

    /// The artifact of (crate, version), its history.
    fn history(&self, krate: &str, version: &str) -> rs::History {
        rs::History::read(&self.svm.get_account(&self.artifact(krate, version)).unwrap().data).unwrap()
    }
}

fn code(e: &str) -> u32 {
    let at = e.find("Custom(").unwrap_or_else(|| panic!("no custom error: {e}")) + 7;
    e[at..].split(')').next().unwrap().parse().unwrap()
}

/// The artifact is the version's first reading and its names, nothing per seat, until it needs
/// more: a latest reading other than the first adds its slot, a yank is marked where its reading
/// already is (the first, the latest) and copied only when it is neither, a first alarm adds the
/// alarm's slots; the caller pays each.
#[test]
fn the_sentry_keeps_a_compact_artifact_grown_only_for_what_it_must_hold() {
    use rs::layout::artifact as A;
    let mut w = World::new();
    let keeper = Keypair::new();
    w.svm.airdrop(&keeper.pubkey(), 1_000_000_000).unwrap();
    let requester = unique();
    w.record(&keeper, "serde", "1.0.215", 1, &[0xc3; 32], &requester).unwrap();
    let art = w.artifact("serde", "1.0.215");
    let names = "serde1.0.215".len();
    let len = |w: &World| w.svm.get_account(&art).unwrap().data.len();
    assert_eq!(len(&w), A::len(names), "one reading: its slot and the names");
    assert_eq!(A::len(names), 365, "365 bytes, 1,269,475 lamports at mainnet's rent");
    let h = w.history("serde", "1.0.215");
    assert_eq!((h.count, h.first.seat, h.first.checksum, h.first_yanked, h.latest), (1, w.seats[1], [0xc3; 32], None, h.first));
    // A second reading, yanked: the latest's slot is added and the yank marked on it, the keeper
    // paying the slot's rent.
    let before = w.svm.get_balance(&keeper.pubkey()).unwrap();
    w.record_y(&keeper, "serde", "1.0.215", 2, &[0xc3; 32], &requester, b"true").unwrap();
    let grown = w.svm.get_account(&art).unwrap();
    assert_eq!(grown.data.len(), A::len(names) + A::SLOT_LEN, "the yanked latest is not copied again");
    assert_eq!((grown.data[A::LATEST_KEPT], grown.data[A::FIRST_YANKED]), (1, A::YANK_LATEST));
    assert_eq!(grown.lamports, w.svm.minimum_balance_for_rent_exemption(A::len(names) + A::SLOT_LEN));
    let growth = w.svm.minimum_balance_for_rent_exemption(A::len(names) + A::SLOT_LEN) - w.svm.minimum_balance_for_rent_exemption(A::len(names));
    assert_eq!(before - w.svm.get_balance(&keeper.pubkey()).unwrap(), 5_000 + growth, "the fee and the growth's rent");
    assert_eq!(w.history("serde", "1.0.215").first_yanked.map(|r| r.seat), Some(w.seats[2]));
    // Another checksum for the same publication, as recent: an alarm, and the newest reading; the
    // yank moves to a slot of its own and the alarm's slots follow.
    w.record(&keeper, "serde", "1.0.215", 0, &[0xee; 32], &requester).unwrap();
    let alarmed = w.svm.get_account(&art).unwrap().data;
    assert_eq!(alarmed.len(), A::len(names) + 2 * A::SLOT_LEN + A::ALARM_LEN);
    assert_eq!(rs::alarm(&alarmed).map(|a| (a.0, a.1.checksum, a.2.checksum)), Some((rs::ALARM_CHANGED, [0xc3; 32], [0xee; 32])));
    let h = w.history("serde", "1.0.215");
    assert_eq!((h.count, h.latest.seat, h.first_yanked.map(|r| r.seat)), (3, w.seats[0], Some(w.seats[2])));
    // A version yanked at its first reading keeps that reading once, marked.
    w.record_y(&keeper, "anyhow", "1.0.93", 0, &[0xa1; 32], &requester, b"true").unwrap();
    let y = w.svm.get_account(&w.artifact("anyhow", "1.0.93")).unwrap().data;
    assert_eq!((y.len(), y[A::FIRST_YANKED], y[A::YANKED]), (A::len("anyhow1.0.93".len()), A::YANK_FIRST, 1), "stored once, not three times");
}

/// While POSTING, the sentry's first and latest readings of a version count, unpaid: readings
/// already recorded complete an attestation at Seal for nothing. Once sealed, only a reading's own
/// request counts.
#[test]
fn readings_already_recorded_complete_it_at_seal_for_nothing() {
    let mut w = World::new();
    let keeper = Keypair::new();
    w.svm.airdrop(&keeper.pubkey(), 1_000_000_000).unwrap();
    let rt = token_acct(&mut w.svm, &keeper.pubkey(), 0);
    let lock = lock3();
    for e in lock.entries.clone() {
        w.record(&keeper, &e.krate, &e.version, 0, &e.checksum, &keeper.pubkey()).unwrap();
    }
    let att = w.attest(&lock, 1, true).unwrap();
    // Another seat's later reading of anyhow is its latest; the first is seat 0's.
    w.record(&keeper, "anyhow", "1.0.93", 1, &[0xa1; 32], &keeper.pubkey()).unwrap();
    assert_eq!(code(&w.reuse(att, "log", "0.4.10", 0, false).unwrap_err()), la::refuse::SUBJECT, "log's artifact for anyhow");
    let mut cu = 0;
    for (i, e) in lock.entries.clone().iter().enumerate() {
        cu = cu.max(w.reuse(att, &e.krate, &e.version, i as u16, false).unwrap());
    }
    println!("reuse: {cu} CU at most");
    assert_eq!(code(&w.reuse(att, "anyhow", "1.0.93", 0, true).unwrap_err()), la::refuse::NOT_WANTED);
    let before = balance(&w.svm, &w.payer_token);
    w.seal(att).unwrap();
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!((v.state(), v.present(), v.u64(L::PAID)), (la::COMPLETE, 3, 0));
    assert_eq!(v.a32(L::DIGEST), lock.digest(), "the digest a reader computes from the lockfile");
    assert_eq!((v.a32(L::SUBJECT), v.a32(L::PAYER), v.root()), (w.subject, w.payer.pubkey(), &b"my-program"[..]));
    assert_eq!((d[L::AUTHORITY_SIGNED], v.a32(L::AUTHORITY)), (1, w.payer.pubkey()));
    assert_eq!((balance(&w.svm, &w.payer_token), balance(&w.svm, &rt)), (before, 0), "nothing deposited, nothing paid");
    // Sealed: a reused reading no longer counts.
    let att2 = w.attest(&lock_of(vec![entry("anyhow", "1.0.93", 0xa1)]), 2, false).unwrap();
    w.seal(att2).unwrap();
    assert_eq!(code(&w.reuse(att2, "anyhow", "1.0.93", 0, false).unwrap_err()), la::refuse::STATE);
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
            let req = w.record(k, &e.krate, &e.version, seat, &e.checksum, &k.pubkey()).unwrap();
            // Anyone's token account of another owner is refused.
            let wrong = if t == t1 { t2 } else { t1 };
            assert_eq!(code(&w.fill(att, req, wrong, i as u16).unwrap_err()), la::refuse::TOKEN);
            cu = cu.max(w.fill(att, req, t, i as u16).unwrap());
        }
    }
    println!("fill (from the request): {cu} CU at most");
    assert_eq!((balance(&w.svm, &t1), balance(&w.svm, &t2)), (3 * BOUNTY, 3 * BOUNTY));
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!((v.state(), v.u64(L::OWED), v.u64(L::PAID), balance(&w.svm, &escrow)), (la::COMPLETE, 0, 6 * BOUNTY, 0));
    assert_eq!(d[L::AUTHORITY_SIGNED], 0, "the authority did not sign");
    // Closing returns both accounts' rent to the payer, from the slot after the one the
    // attestation was created in (a Close in that slot is refused NOT_YET; tested below).
    w.warp(1);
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
    assert_eq!(v.a32(L::FAIL_REQUESTER), k.pubkey());
    let r = rs::Reading::from_bytes(&d[L::FAIL_READING..]).unwrap();
    assert_eq!((r.request, r.checksum, r.seat), (bad, [0xee; 32], w.seats[1]));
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
    // Past the deadline a reading taken in time is no longer paid, Reclaim or not (kimi F4).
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

/// `Fill` takes the request itself: a reading of that entry (its template recomputed), a request of
/// the base program at its own address, fresh under the sentry's age limit, from a seat the
/// attestation accepts, once a seat.
#[test]
fn fill_takes_only_a_fresh_reading_of_that_entry_from_an_accepted_seat_once() {
    let mut w = World::new();
    let lock = lock3();
    let att = w.attest(&lock, 2, false).unwrap();
    w.seal(att).unwrap();
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    let req = w.record(&k, "log", "0.4.10", 1, &[0xb2; 32], &k.pubkey()).unwrap();
    assert_eq!(code(&w.fill(att, req, t, 0).unwrap_err()), la::refuse::EVIDENCE, "log's reading for anyhow");
    assert_eq!(code(&w.fill(att, req, t, 3).unwrap_err()), la::refuse::INDEX);
    // The same bytes in an account the base program does not own, and at another address.
    let mut forged = w.svm.get_account(&req).unwrap();
    forged.owner = sdk(&unique());
    let f = unique();
    w.svm.set_account(f, forged.clone()).unwrap();
    assert_eq!(code(&w.fill(att, f, t, 1).unwrap_err()), la::refuse::EVIDENCE);
    forged.owner = sdk(&w.sol);
    let moved = unique();
    w.svm.set_account(moved, forged).unwrap();
    assert_eq!(code(&w.fill(att, moved, t, 1).unwrap_err()), la::refuse::EVIDENCE);
    // Older than the sentry's age limit.
    let stale = w.fulfilled_y("log", "0.4.10", 0, &[0xb2; 32], &k.pubkey(), b"false", NOW as u64 - 3_601);
    assert_eq!(code(&w.fill(att, stale, t, 1).unwrap_err()), la::refuse::EVIDENCE);
    w.fill(att, req, t, 1).unwrap();
    assert_eq!(code(&w.fill(att, req, t, 1).unwrap_err()), la::refuse::COUNTED);
    // Closed (the keeper settles and closes it after): nothing left to count.
    let gone = w.record(&k, "log", "0.4.10", 2, &[0xb2; 32], &k.pubkey()).unwrap();
    w.svm.set_account(gone, account(&SYSTEM, 0, vec![])).unwrap();
    let ix = w.att_ix.fill(att, w.sentry, gone, t, 1, &pqtlsn_sol_client::sentry::At::single([0; 32], gone));
    assert_eq!(code(&w.send(&[ix], &k, &[]).unwrap_err()), la::refuse::EVIDENCE);
    // A seat this attestation does not accept, though the sentry lists it.
    let lock1 = lock_of(vec![entry("log", "0.4.10", 0xb2)]);
    let all = w.seats.clone();
    w.seats.truncate(2);
    let narrow = w.attest(&lock1, 1, false).unwrap();
    w.seats = all;
    let r3 = w.record(&k, "log", "0.4.10", 2, &[0xb2; 32], &k.pubkey()).unwrap();
    assert_eq!(code(&w.fill(narrow, r3, t, 0).unwrap_err()), la::refuse::SEAT);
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
fn a_reading_through_another_sentry_is_not_this_attestations() {
    let mut w = World::new();
    let lock1 = lock_of(vec![entry("log", "0.4.10", 0xb2)]);
    let att = w.attest(&lock1, 1, false).unwrap();
    // A second sentry of the same program, another admin, the same seats and keys.
    let admin2 = Keypair::new();
    w.svm.airdrop(&admin2.pubkey(), 1_000_000_000).unwrap();
    let sentry2 = pda(&[rs::layout::sentry::SEED, &admin2.pubkey()], &w.sentry_program);
    let mut d = w.svm.get_account(&w.sentry).unwrap();
    d.data[rs::layout::sentry::ADMIN..rs::layout::sentry::ADMIN + 32].copy_from_slice(&admin2.pubkey());
    w.svm.set_account(sentry2, d).unwrap();
    let p1 = w.payer.insecure_clone();
    let req = w.record(&p1, "log", "0.4.10", 0, &[0xb2; 32], &p1.pubkey()).unwrap();
    let t = token_acct(&mut w.svm, &p1.pubkey(), 0);
    let s1 = w.sentry;
    w.sentry = sentry2;
    assert_eq!(code(&w.fill(att, req, t, 0).unwrap_err()), la::refuse::SENTRY);
    w.sentry = s1;
    w.fill(att, req, t, 0).unwrap();
}

#[test]
fn create_refuses_a_subject_that_is_not_the_program_and_a_seal_before_every_entry() {
    let mut w = World::new();
    let plain = unique();
    w.svm.airdrop(&plain, 1_000_000).unwrap();
    w.subject = plain;
    assert_eq!(code(&w.attest(&lock3(), 1, false).unwrap_err()), la::refuse::PROGRAM, "not executable");
    w.subject = [0xc0; 32];
    // A root that is not a crate name.
    let bad_root = Lock { root: "1st".into(), ..lock3() };
    assert_eq!(code(&w.attest(&bad_root, 1, false).unwrap_err()), la::refuse::TERMS);
    // Posting only part of the lockfile.
    let lock = lock3();
    let att = Keypair::new();
    let lists = Lists { seats: w.seats.clone(), ..Lists::default() };
    let len = AttIx::account_len(&lock, 1, &lists).unwrap();
    let lamports = w.svm.minimum_balance_for_rent_exemption(len);
    let p = w.payer.pubkey();
    let mut alloc = vec![0u8; 4];
    alloc.extend(lamports.to_le_bytes());
    alloc.extend((len as u64).to_le_bytes());
    alloc.extend(w.att_ix.program);
    let create_account =
        Instruction { program: SYSTEM, accounts: vec![AccountMeta::writable_signer(p), AccountMeta::writable_signer(att.pubkey())], data: alloc };
    let terms = lf::Terms { subject: w.subject, quorum: 1, lists: &lists, bounty: BOUNTY, deadline_slots: DEADLINE, watch: lf::Watch::default() };
    let create = w.att_ix.create(p, att.pubkey(), w.sentry, program_data(&w.subject), None, &terms, &lock).unwrap();
    let payer = w.payer.insecure_clone();
    w.send(&[create_account, create], &payer, &[&att]).unwrap();
    let first = lock_of(lock.entries[..2].to_vec());
    w.send(&[w.att_ix.post(p, att.pubkey(), &first.post_batches(900)[0])], &payer, &[]).unwrap();
    assert_eq!(code(&w.seal(att.pubkey()).unwrap_err()), la::refuse::INCOMPLETE);
    let d = w.view(&att.pubkey());
    let slot = u64::from_le_bytes(d[L::DEPLOY_SLOT..L::DEPLOY_SLOT + 8].try_into().unwrap());
    let pd = w.svm.get_account(&program_data(&w.subject)).unwrap().data;
    assert_eq!(slot, u64::from_le_bytes(pd[4..12].try_into().unwrap()), "the ProgramData's deploy slot");
}

/// The attestation records the root package; a reader recomputes its closure from the lockfile and
/// the members' manifests: equal, it is the attestation's; read without the manifest that drops a
/// dev-dependency, or of another package, it is refused, naming why.
#[test]
fn a_closure_that_differs_from_the_attested_one_is_refused() {
    let lockfile = r#"version = 4

[[package]]
name = "my-program"
version = "0.1.0"
dependencies = [
 "anyhow",
 "log",
 "serde",
]

[[package]]
name = "my-cli"
version = "0.1.0"
dependencies = [
 "log",
 "my-program",
]

[[package]]
name = "anyhow"
version = "1.0.93"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"

[[package]]
name = "log"
version = "0.4.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"

[[package]]
name = "serde"
version = "1.0.215"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
"#;
    let manifest = "[package]\nname = \"my-program\"\nversion = \"0.1.0\"\n\n[dependencies]\nlog = \"0.4\"\nserde = \"1\"\n\n[dev-dependencies]\nanyhow = \"1\"\n";
    let manifests = std::collections::HashMap::from([("my-program".to_string(), manifest.to_string())]);
    let lock = lf::of_text(lockfile, "my-program", &manifests).unwrap();
    assert_eq!(lock.entries.iter().map(|e| e.krate.as_str()).collect::<Vec<_>>(), ["log", "serde"], "anyhow is a dev-dependency");
    let mut w = World::new();
    let att = w.attest(&lock, 1, false).unwrap();
    let d = w.view(&att);
    assert_eq!(lf::closure_objection(&d, &lock, false), None, "the reader's closure is the attested one");
    let no_manifest = lf::of_text(lockfile, "my-program", &std::collections::HashMap::new()).unwrap();
    let why = lf::closure_objection(&d, &no_manifest, false).unwrap();
    assert!(why.contains("digest differs") && why.contains("Cargo.toml of my-program"), "{why}");
    let cli = lf::of_text(lockfile, "my-cli", &manifests).unwrap();
    assert!(lf::closure_objection(&d, &cli, false).unwrap().contains("not of my-cli"));
    // An attestation of the whole lockfile is not the closure's either.
    let whole = Lock { entries: no_manifest.entries.clone(), ..lock.clone() };
    let att2 = w.attest(&whole, 1, false).unwrap();
    assert!(lf::closure_objection(&w.view(&att2), &lock, false).unwrap().contains("digest differs"));
}

/// The `sol` workspace's own `Cargo.lock`, the closure of the client crate, posted and sealed, then
/// one reading counted: the cost of each step, measured.
#[test]
fn a_real_closure_is_posted_sealed_and_filled_and_measured() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../Cargo.lock");
    let lock = lf::read(&path, "pqtlsn-sol-client").unwrap();
    // The path crates outside `sol/` (`../crates/*`) are not members of its workspace: the lockfile
    // holds none of their dev-dependencies, and no manifest beside it names them.
    assert!(lock.unread.iter().all(|p| p.starts_with("pqtlsn-") && !p.starts_with("pqtlsn-sol")), "{:?}", lock.unread);
    let mut w = World::new();
    w.watch.osv_sentry = Some(w.osv_sentry);
    let t0 = std::time::Instant::now();
    let att = w.attest(&lock, 1, true).unwrap();
    let len = w.view(&att).len();
    // The entries go in v1-sized batches: a third or fewer of the transactions 900-B batches take.
    let posts = w.post_batches(&lock, &att).len();
    let legacy_posts = lock.post_batches(900).len();
    assert!(3 * posts <= legacy_posts, "{posts} Post transactions, {legacy_posts} in 900-B batches");
    let deposit_before = balance(&w.svm, &w.payer_token);
    let seal_cu = w.seal(att).unwrap();
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    let e = lock.entries[lock.entries.len() / 2].clone();
    let req = w.record(&k, &e.krate, &e.version, 0, &e.checksum, &k.pubkey()).unwrap();
    let fill_cu = w.fill(att, req, t, (lock.entries.len() / 2) as u16).unwrap();
    println!(
        "closure of {}: {} of {} crates.io entries (others {}, paths {}), heap {} B, attestation {} B ({} lamports here), {} Post txs ({} in 900-B batches), seal {} CU (deposit {}), fill {} CU, {:.1} s",
        lock.root,
        lock.entries.len(),
        lock.lockfile_entries,
        lock.others.len(),
        lock.paths.len(),
        lock.heap_len(),
        len,
        w.svm.minimum_balance_for_rent_exemption(len),
        posts,
        legacy_posts,
        seal_cu,
        deposit_before - balance(&w.svm, &w.payer_token),
        fill_cu,
        t0.elapsed().as_secs_f64()
    );
    let d = w.view(&att);
    assert_eq!(View::new(&d).unwrap().a32(L::DIGEST), lock.digest());
    assert_eq!(balance(&w.svm, &t), BOUNTY);
    // The largest batch one request record holds, from the first entry: one OSV session for all of
    // them, swept and one advisory flagged (the template rebuilt on-chain from the entries).
    let names: Vec<(&str, &str)> = lock.entries.iter().map(|e| (e.krate.as_str(), e.version.as_str())).collect();
    let fits = |n: usize| {
        let body = rs::osv_batch_body_len(names[..n].iter().map(|(c, v)| (c.as_bytes(), v.as_bytes()))).unwrap();
        let mut head = [0u8; rs::MAX_BATCH_HEAD];
        rs::osv_batch_head(OSV_HOST, body, &mut head).is_some_and(|h| h + body <= rs::MAX_BATCH_TEMPLATE)
    };
    let n = (1..=names.len()).take_while(|&n| fits(n)).last().unwrap();
    let r = unique();
    let req = w.batch(&names[..n], &[(7, b"RUSTSEC-2026-0001")], 0, &r, NOW as u64 - 5);
    let s = Keypair::new();
    w.svm.airdrop(&s.pubkey(), 1_000_000_000).unwrap();
    let sweep_cu = w.send(&[w.att_ix.sweep(s.pubkey(), att, w.osv_sentry, req, 0, n as u16)], &s, &[]).unwrap();
    let flag_cu = w
        .send(
            &[w.att_ix.flag(s.pubkey(), att, w.made(&att), 7, la::ADVISORY, w.osv_sentry, req, FlagReading::Advisory { first: 0, n: n as u16 }, &[])],
            &s,
            &[],
        )
        .unwrap();
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!((v.entry(7).unwrap().advisory, v.entry(8).unwrap().advisory), (la::ADV_LISTED, la::ADV_NONE));
    println!("an OSV batch of {n} entries ({} B of request): sweep {sweep_cu} CU, flag {flag_cu} CU", {
        let body = rs::osv_batch_body_len(names[..n].iter().map(|(c, v)| (c.as_bytes(), v.as_bytes()))).unwrap();
        body + 120
    });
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
        let req = w.record(&k, &e.krate, &e.version, 0, &e.checksum, &k.pubkey()).unwrap();
        w.fill(att, req, t, i as u16).unwrap();
    }
    assert_eq!(View::new(&w.view(&att)).unwrap().state(), la::COMPLETE);
    att
}

fn flag_view(w: &World, att: &Address, index: u16, kind: u8) -> Vec<u8> {
    w.svm.get_account(&w.att_ix.flag_address(att, w.made(att), index, kind)).unwrap().data
}

/// One OSV batch reading of every entry: Sweep records the negatives (anyhow, log) and the one
/// advisory (serde), dated; the same reading confirms serde's ADVISORY flag and pays its requester.
/// A yank is flagged from a crates.io reading. A later batch withdrawing the advisory is recorded
/// as the latest; nothing is paid twice.
#[test]
fn a_batch_reading_sweeps_every_entry_and_raises_one_advisory_flag() {
    let mut w = World::new();
    let att = complete_watched(&mut w);
    let (r1, r2) = (unique(), unique());
    let (t1, t2) = (token_acct(&mut w.svm, &r1, 0), token_acct(&mut w.svm, &r2, 0));
    let adv = w.batch3(&[(2, b"RUSTSEC-2026-0009")], 2, &r2, NOW as u64 - 50);
    let cu = w.sweep(att, adv).unwrap();
    println!("sweep (3 entries, one batch reading) {cu} CU");
    let v = |w: &World| -> Vec<(u8, u64)> {
        let d = w.view(&att);
        let v = View::new(&d).unwrap();
        (0..3).map(|i| v.entry(i).map(|e| (e.advisory, e.advisory_date)).unwrap()).collect()
    };
    let date = NOW as u64 - 50;
    assert_eq!(v(&w), [(la::ADV_NONE, date), (la::ADV_NONE, date), (la::ADV_LISTED, date)], "two authenticated negatives, one advisory");
    assert_eq!(code(&w.sweep(att, adv).unwrap_err()), la::refuse::NOTHING_NEW, "the same reading again");
    let cu = w.flag(att, 2, la::ADVISORY, adv, &[t2]).unwrap();
    println!("flag (advisory from a batch reading, creating the flag, paying) {cu} CU");
    assert_eq!(balance(&w.svm, &t2), FLAG_BOUNTY);
    assert_eq!(code(&w.flag(att, 1, la::ADVISORY, adv, &[t2]).unwrap_err()), la::refuse::NOTHING_NEW, "log: none listed, no flag to note");
    // log 0.4.10 yanked, read by seat 1 for r1.
    let yank = w.fulfilled_y("log", "0.4.10", 1, &[0xb2; 32], &r1, b"true", NOW as u64 - 100);
    assert_eq!(code(&w.flag(att, 1, la::YANKED, yank, &[t2]).unwrap_err()), la::refuse::TOKEN, "the reading's requester, not anyone's");
    w.flag(att, 1, la::YANKED, yank, &[t1]).unwrap();
    assert_eq!(balance(&w.svm, &t1), FLAG_BOUNTY);
    let d = w.view(&att);
    let view = View::new(&d).unwrap();
    assert_eq!((view.state(), view.u64(L::FLAG_PAID)), (la::COMPLETE, 2 * FLAG_BOUNTY), "an advisory is not a mismatch");
    let f = flag_view(&w, &att, 2, la::ADVISORY);
    assert_eq!(f.len(), L::flag::len(1), "a flag of a quorum-1 attestation: 368 bytes");
    let fv = la::FlagView::new(&f).unwrap();
    assert_eq!((fv.confirmed(), fv.id(), fv.attestation(), fv.index()), (true, &b"RUSTSEC-2026-0009"[..], att, 2));
    assert_eq!(fv.evidence(0).map(|e| (e.seat, e.request, e.requester, e.date)), Some((w.seats[2], adv, r2, date)));
    // Withdrawn later: the sweep and the flag record it as the latest; the flag stays.
    let clean = w.batch3(&[], 0, &r1, NOW as u64 - 10);
    w.sweep(att, clean).unwrap();
    assert_eq!(v(&w)[2], (la::ADV_NONE, NOW as u64 - 10));
    w.flag(att, 2, la::ADVISORY, clean, &[]).unwrap();
    let f = flag_view(&w, &att, 2, la::ADVISORY);
    let fv = la::FlagView::new(&f).unwrap();
    assert!(fv.confirmed() && !fv.latest_listed());
    assert_eq!((balance(&w.svm, &t1), balance(&w.svm, &t2)), (FLAG_BOUNTY, FLAG_BOUNTY), "paid once");
}

/// A batch reading is tied to the attestation's entries by its template, rebuilt on-chain from them
/// in order, to the OSV sentry's keys, and to the attestation's seats; its queries must tile the
/// batch.
#[test]
fn a_batch_is_tied_to_the_entries_by_the_template_and_to_the_sources_keys_and_seats() {
    let mut w = World::new();
    let att = complete_watched(&mut w);
    let r = unique();
    let t = token_acct(&mut w.svm, &r, 0);
    // Another version in the batch, or the entries in another order: not this batch's template.
    let other = w.batch(&[("anyhow", "1.0.93"), ("log", "0.4.10"), ("serde", "1.0.214")], &[(2, b"RUSTSEC-2026-0009")], 1, &r, NOW as u64 - 5);
    assert_eq!(code(&w.flag(att, 2, la::ADVISORY, other, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    assert_eq!(code(&w.sweep(att, other).unwrap_err()), la::refuse::EVIDENCE);
    let swapped = w.batch(&[("log", "0.4.10"), ("anyhow", "1.0.93"), ("serde", "1.0.215")], &[], 1, &r, NOW as u64 - 5);
    assert_eq!(code(&w.sweep(att, swapped).unwrap_err()), la::refuse::EVIDENCE);
    // A crates.io reading as an advisory, through the crates.io sentry: not the OSV sentry.
    let yank = w.fulfilled_y("log", "0.4.10", 1, &[0xb2; 32], &r, b"true", NOW as u64 - 5);
    let s = Keypair::new();
    w.svm.airdrop(&s.pubkey(), 1_000_000_000).unwrap();
    let ix = w.att_ix.flag(s.pubkey(), att, w.made(&att), 1, la::ADVISORY, w.sentry, yank, FlagReading::Advisory { first: 0, n: 3 }, &[t]);
    assert_eq!(code(&w.send(&[ix], &s, &[]).unwrap_err()), la::refuse::SENTRY);
    // A batch reading offered as a yank.
    let adv = w.batch3(&[(1, b"RUSTSEC-2026-0009")], 1, &r, NOW as u64 - 5);
    assert_eq!(code(&w.flag(att, 1, la::YANKED, adv, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // The batch named for entries 0..2 (the reading covers 0..3); an entry outside the range.
    let ix = w.att_ix.flag(s.pubkey(), att, w.made(&att), 1, la::ADVISORY, w.osv_sentry, adv, FlagReading::Advisory { first: 0, n: 2 }, &[t]);
    assert_eq!(code(&w.send(&[ix], &s, &[]).unwrap_err()), la::refuse::EVIDENCE);
    let ix = w.att_ix.flag(s.pubkey(), att, w.made(&att), 2, la::ADVISORY, w.osv_sentry, adv, FlagReading::Advisory { first: 0, n: 2 }, &[t]);
    assert_eq!(code(&w.send(&[ix], &s, &[]).unwrap_err()), la::refuse::INDEX);
    // A seat the attestation does not accept, though the sentry might.
    w.seats.push(unique());
    let stranger = w.batch3(&[(1, b"RUSTSEC-2026-0009")], 3, &r, NOW as u64 - 5);
    assert_eq!(code(&w.flag(att, 1, la::ADVISORY, stranger, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // A request account at an address that is not its own.
    let mut acct = w.svm.get_account(&adv).unwrap();
    acct.data[rq::NONCE] ^= 1;
    let moved = unique();
    w.svm.set_account(moved, acct).unwrap();
    assert_eq!(code(&w.flag(att, 1, la::ADVISORY, moved, &[t]).unwrap_err()), la::refuse::EVIDENCE);
    // No OSV sentry named: advisories are not read.
    w.watch.osv_sentry = None;
    let att2 = w.attest(&lock3(), 1, false).unwrap();
    assert_eq!(code(&w.flag(att2, 1, la::ADVISORY, adv, &[t]).unwrap_err()), la::refuse::KIND);
    assert_eq!(balance(&w.svm, &t), 0);
}

/// What stays when an attestation is filled, flagged, swept and closed: the artifact of each
/// version (`artifact::len(names)`, grown by the latest's slot where a second reading became the
/// latest; a yank on it is marked, not copied) and each flag
/// (`flag::len(quorum)`), nothing else; the attestation's and its escrow's rent are back with the
/// payer.
#[test]
fn an_attestation_filled_and_closed_leaves_only_the_stated_rent() {
    use rs::layout::artifact as A;
    let mut w = World::new();
    let att = complete_watched(&mut w);
    let (k, t) = keeper(&mut w);
    // log yanked, flagged from that very reading.
    let yank = w.record_y(&k, "log", "0.4.10", 1, &[0xb2; 32], &k.pubkey(), b"true").unwrap();
    w.flag(att, 1, la::YANKED, yank, &[t]).unwrap();
    let adv = w.batch3(&[(2, b"RUSTSEC-2026-0009")], 2, &k.pubkey(), NOW as u64 - 5);
    w.sweep(att, adv).unwrap();
    w.flag(att, 2, la::ADVISORY, adv, &[t]).unwrap();
    assert_eq!(balance(&w.svm, &t), 2 * FLAG_BOUNTY);
    w.warp(WATCH + 1);
    let payer = w.payer.insecure_clone();
    let escrow = w.att_ix.escrow(&att);
    let back = w.svm.get_balance(&att).unwrap() + w.svm.get_balance(&escrow).unwrap();
    let made = w.made(&att);
    let before = w.svm.get_balance(&payer.pubkey()).unwrap();
    w.send(&[w.att_ix.close(payer.pubkey(), att, w.payer_token)], &payer, &[]).unwrap();
    assert_eq!(w.svm.get_balance(&payer.pubkey()).unwrap(), before + back - 5_000, "the attestation's and the escrow's rent, back");
    // What stays: three artifacts and two flags, each at its stated size and rent.
    let mut want = 0;
    let mut stays = 0;
    for (e, yanked) in lock3().entries.iter().zip([false, true, false]) {
        let a = w.svm.get_account(&w.artifact(&e.krate, &e.version)).unwrap();
        let len = A::len(e.krate.len() + e.version.len()) + if yanked { A::SLOT_LEN } else { 0 };
        assert_eq!(a.data.len(), len, "{}", e.krate);
        want += w.svm.minimum_balance_for_rent_exemption(len);
        stays += a.lamports;
    }
    for (i, kind) in [(1, la::YANKED), (2, la::ADVISORY)] {
        let f = w.svm.get_account(&w.att_ix.flag_address(&att, made, i, kind)).unwrap();
        assert_eq!(f.data.len(), L::flag::len(1));
        want += w.svm.minimum_balance_for_rent_exemption(L::flag::len(1));
        stays += f.lamports;
    }
    assert_eq!(stays, want);
    let per_entry = w.svm.minimum_balance_for_rent_exemption(A::len("serde1.0.215".len()));
    println!(
        "left: {stays} lamports for 3 entries and 2 flags; an entry's artifact {} B = {per_entry} lamports here, a flag {} B = {} lamports",
        A::len("serde1.0.215".len()),
        L::flag::len(1),
        w.svm.minimum_balance_for_rent_exemption(L::flag::len(1))
    );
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
    let adv = w.batch3(&[(0, b"GHSA-r6v5-fh4h-64xc")], 0, &r, NOW as u64 - 5);
    w.flag(att, 0, la::ADVISORY, adv, &[t]).unwrap();
    assert_eq!(balance(&w.svm, &t), FLAG_BOUNTY);
    let before = balance(&w.svm, &w.payer_token);
    w.send(&[w.att_ix.reclaim(att, w.payer_token)], &s, &[]).unwrap();
    assert_eq!(balance(&w.svm, &w.payer_token) - before, POOL - FLAG_BOUNTY);
    let made = w.made(&att);
    w.send(&[w.att_ix.close(payer.pubkey(), att, w.payer_token)], &payer, &[]).unwrap();
    assert!(w.svm.get_account(&w.att_ix.flag_address(&att, made, 1, la::YANKED)).is_some(), "flags outlive the attestation");
}

/// Review F4: a flag is the flag of an attestation as created, not of whatever is at its address
/// later. Attestation A at key K confirms a yank flag on entry 1 (log 0.4.10) and pays its bounty;
/// A closes (not in the slot it was created in: the payer waits one); the payer makes B at K, whose
/// entry 1 is another version (log 0.4.11). A yank reading of B's entry 1 creates a fresh flag,
/// confirms it and pays its bounty from B's pool: B's flag address is not A's (the created slot is
/// in the seeds), and A's flag stays where it was, naming A's created slot.
#[test]
fn an_attestation_made_again_at_its_address_inherits_no_flag() {
    let mut w = World::new();
    w.watch = lf::Watch { flag_bounty: FLAG_BOUNTY, pool: POOL, slots: WATCH, osv_sentry: Some(w.osv_sentry) };
    let key = Keypair::new();
    let payer = w.payer.insecure_clone();
    // A, complete, its yank flag on log confirmed and paid.
    let a = w.attest_at(&key, &lock3(), 1, false).unwrap();
    w.seal(a).unwrap();
    let (k, t) = keeper(&mut w);
    for (i, e) in lock3().entries.iter().enumerate() {
        let req = w.record(&k, &e.krate, &e.version, 0, &e.checksum, &k.pubkey()).unwrap();
        w.fill(a, req, t, i as u16).unwrap();
    }
    let yank = w.record_y(&k, "log", "0.4.10", 1, &[0xb2; 32], &k.pubkey(), b"true").unwrap();
    let paid = balance(&w.svm, &t);
    w.flag(a, 1, la::YANKED, yank, &[t]).unwrap();
    assert_eq!(balance(&w.svm, &t) - paid, FLAG_BOUNTY);
    let made_a = w.made(&a);
    let flag_a = w.att_ix.flag_address(&a, made_a, 1, la::YANKED);
    w.warp(WATCH + 1);
    w.send(&[w.att_ix.close(payer.pubkey(), a, w.payer_token)], &payer, &[]).unwrap();
    // B at K: entry 1 another version of log.
    let lock_b = lock_of(vec![entry("anyhow", "1.0.93", 0xa1), entry("log", "0.4.11", 0xb3), entry("serde", "1.0.215", 0xc3)]);
    let b = w.attest_at(&key, &lock_b, 1, false).unwrap();
    assert_eq!(b, a, "the same address");
    // Not closed in the slot it was made in (so a later B has a later created slot).
    assert_eq!(code(&w.send(&[w.att_ix.close(payer.pubkey(), b, w.payer_token)], &payer, &[]).unwrap_err()), la::refuse::NOT_YET);
    w.seal(b).unwrap();
    let made_b = w.made(&b);
    assert!(made_b > made_a);
    let flag_b = w.att_ix.flag_address(&b, made_b, 1, la::YANKED);
    assert_ne!(flag_b, flag_a);
    let yank_b = w.record_y(&k, "log", "0.4.11", 1, &[0xb3; 32], &k.pubkey(), b"true").unwrap();
    let paid = balance(&w.svm, &t);
    w.flag(b, 1, la::YANKED, yank_b, &[t]).unwrap();
    assert_eq!(balance(&w.svm, &t) - paid, FLAG_BOUNTY, "B's first confirmation pays its bounty");
    let fb = flag_view(&w, &b, 1, la::YANKED);
    let fv = la::FlagView::new(&fb).unwrap();
    assert_eq!((fv.confirmed(), fv.n_counted(), fv.attestation_slot(), fv.evidence(0).unwrap().request), (true, 1, made_b, yank_b));
    let fa = w.svm.get_account(&flag_a).unwrap().data;
    let fv = la::FlagView::new(&fa).unwrap();
    assert_eq!((fv.attestation(), fv.attestation_slot(), fv.evidence(0).unwrap().request), (a, made_a, yank), "A's flag stays, A's");
    assert_eq!(u32::from_le_bytes(w.view(&b)[L::N_CONFIRMED..L::N_CONFIRMED + 4].try_into().unwrap()), 1, "B counts its own flag only");
}

// --- seats accepted by image and platform, provers, and the brake --------------------------

/// A keeper with a DREGG account; both.
fn keeper(w: &mut World) -> (Keypair, Address) {
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    (k, t)
}

/// The goal: a seat nobody ever listed by address, attested running a listed image on a listed platform, has its
/// reading recorded by the sentry (its appraisal kept beside it) and counted by an attestation
/// that lists the image, and the reading's requester is paid the bounty. The same TD
/// rebooted is a new seat at a new address with a new record: its readings count the same way,
/// with no list edited anywhere.
#[test]
fn an_attested_seat_nobody_listed_counts_and_is_paid_and_its_reboot_needs_no_edit() {
    let mut w = World::new();
    w.images = vec![IMAGE];
    let lock = lock3();
    let att = w.attest(&lock, 1, false).unwrap();
    w.seal(att).unwrap();
    let (k, t) = keeper(&mut w);
    let sentry_before = w.svm.get_account(&w.sentry).unwrap().data;
    let x = w.attested_seat(IMAGE, 17);
    let req = w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap();
    let got = w.history("anyhow", "1.0.93").first;
    assert_eq!((got.seat, got.appraisal.map(|a| (a.image, a.tcb_eval))), (w.seats[x], Some((IMAGE, 17))));
    w.fill(att, req, t, 0).unwrap();
    assert_eq!(balance(&w.svm, &t), BOUNTY, "the reading's requester is paid");
    // Rebooted: a new seat, a new record, the same image; nobody edits anything.
    let y = w.attested_seat(IMAGE, 17);
    assert_ne!(w.seats[x], w.seats[y]);
    let req2 = w.record(&k, "log", "0.4.10", y, &[0xb2; 32], &k.pubkey()).unwrap();
    w.fill(att, req2, t, 1).unwrap();
    assert_eq!(balance(&w.svm, &t), 2 * BOUNTY);
    assert_eq!(w.svm.get_account(&w.sentry).unwrap().data, sentry_before, "the sentry's terms were never edited");
    let d = w.view(&att);
    let v = View::new(&d).unwrap();
    assert_eq!((v.entry(0).unwrap().counted, v.entry(1).unwrap().counted), (&w.seats[x][..], &w.seats[y][..]), "each seat counted as itself");
}

/// An attested seat running an image the sentry does not list is refused, and one appraised below
/// its floors; an attestation refuses a reading of an image it does not list; a sentry that lists
/// the image on another platform only refuses it too.
#[test]
fn an_unlisted_image_or_platform_is_refused() {
    let mut w = World::new();
    let (k, t) = keeper(&mut w);
    let other = w.attested_seat([0x6e; 32], 17);
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", other, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::IMAGE);
    let low = w.attested_seat(IMAGE, 16);
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", low, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::FLOOR);
    let never = w.seats.len();
    w.seats.push(unique());
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", never, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::SEAT, "not attested at all");
    // The sentry takes IMAGE; an attestation listing another image does not.
    w.images = vec![[0x6f; 32]];
    let att = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att).unwrap();
    let x = w.attested_seat(IMAGE, 17);
    let req = w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap();
    assert_eq!(code(&w.fill(att, req, t, 0).unwrap_err()), la::refuse::IMAGE);
    assert_eq!(balance(&w.svm, &t), 0);
    // The sentry lists the image on another platform only: the seat on ON_PLATFORM is refused.
    w.set_terms(&Lists { seats: w.seats[..3].to_vec(), images: vec![IMAGE], platforms: vec![[0x7b; 32]], floors: FLOORS, provers: vec![] }).unwrap();
    assert_eq!(
        code(&w.record(&k, "log", "0.4.10", x, &[0xb2; 32], &k.pubkey()).unwrap_err()),
        rs::refuse::PLATFORM,
        "a listed image on an unlisted platform"
    );
}

/// Terms that list provers take a reading only if its request's submitter is one of them: the
/// sentry's, and an attestation's, fixed at its creation. The request itself is what counts, so a
/// reading through an unlisted prover blocks nothing: the same seat through a listed one counts.
#[test]
fn a_prover_list_refuses_another_submitter() {
    let mut w = World::new();
    let (k, t) = keeper(&mut w);
    let p = unique();
    let lists = Lists { seats: w.seats[..3].to_vec(), images: vec![IMAGE], platforms: vec![ON_PLATFORM], floors: FLOORS, provers: vec![p] };
    w.set_terms(&lists).unwrap();
    let x = w.attested_seat(IMAGE, 17);
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::PROVER, "the keeper proved it");
    assert_eq!(code(&w.record(&k, "anyhow", "1.0.93", 0, &[0xa1; 32], &k.pubkey()).unwrap_err()), rs::refuse::PROVER, "a listed seat too");
    w.prover = Some(p);
    let req = w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap();
    assert_eq!(w.history("anyhow", "1.0.93").first.submitter, p);
    // An attestation listing another prover refuses that reading; one listing `p` counts it.
    w.images = vec![IMAGE];
    let q = unique();
    w.provers = vec![q];
    let att = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att).unwrap();
    assert_eq!(code(&w.fill(att, req, t, 0).unwrap_err()), la::refuse::PROVER);
    w.provers = vec![p];
    let att2 = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att2).unwrap();
    w.fill(att2, req, t, 0).unwrap();
    assert_eq!(balance(&w.svm, &t), BOUNTY);
    // The first attestation: the same seat through its listed prover counts.
    w.set_terms(&Lists { provers: vec![], ..lists }).unwrap();
    w.prover = Some(q);
    let through_q = w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap();
    w.fill(att, through_q, t, 0).unwrap();
    assert_eq!(View::new(&w.view(&att)).unwrap().entry(0).unwrap().counted, &w.seats[x][..]);
}

/// Two attested seats running one listed image are two seats: each counts toward a quorum
/// of two, and each reading's requester is paid. The same seat does not count twice.
#[test]
fn two_attested_seats_each_count_toward_a_quorum_of_two() {
    let mut w = World::new();
    w.listed = 0;
    w.images = vec![IMAGE];
    let lock = lock_of(vec![entry("serde", "1.0.215", 0xc3)]);
    let att = w.attest(&lock, 2, false).unwrap();
    w.seal(att).unwrap();
    let ((k1, t1), (k2, t2)) = (keeper(&mut w), keeper(&mut w));
    let (a, b) = (w.attested_seat(IMAGE, 17), w.attested_seat(IMAGE, 20));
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

/// The brake: the sentry's admin removes the image (or raises a floor). New readings from
/// seats running it are refused, old and new seats alike; what was recorded stays, and a reading
/// taken before still counts for an attestation whose own lists name the image.
#[test]
fn removing_the_image_stops_new_readings_and_keeps_old_ones() {
    let mut w = World::new();
    let (k, t) = keeper(&mut w);
    let x = w.attested_seat(IMAGE, 17);
    let old = w.record(&k, "anyhow", "1.0.93", x, &[0xa1; 32], &k.pubkey()).unwrap();
    // A floor raised above the seat's appraisal stops it.
    w.set_terms(&Lists {
        seats: w.seats[..3].to_vec(),
        images: vec![IMAGE],
        platforms: vec![ON_PLATFORM],
        floors: Floors { min_tcb_eval: 18, ..FLOORS },
        provers: vec![],
    })
    .unwrap();
    assert_eq!(code(&w.record(&k, "log", "0.4.10", x, &[0xb2; 32], &k.pubkey()).unwrap_err()), rs::refuse::FLOOR);
    // The image removed: no seat running it records, a new one included.
    w.set_terms(&Lists { seats: w.seats[..3].to_vec(), ..Lists::default() }).unwrap();
    assert_eq!(code(&w.record(&k, "log", "0.4.10", x, &[0xb2; 32], &k.pubkey()).unwrap_err()), rs::refuse::IMAGE);
    let y = w.attested_seat(IMAGE, 17);
    assert_eq!(code(&w.record(&k, "log", "0.4.10", y, &[0xb2; 32], &k.pubkey()).unwrap_err()), rs::refuse::IMAGE);
    // What was recorded stays: the artifact's history, appraisal and all.
    let h = w.history("anyhow", "1.0.93");
    assert_eq!((h.first.seat, h.first.appraisal.map(|a| a.image)), (w.seats[x], Some(IMAGE)));
    // The sentry's keys still pin the server; the attestation's own lists decide the seat.
    w.images = vec![IMAGE];
    let att = w.attest(&lock3(), 1, false).unwrap();
    w.seal(att).unwrap();
    w.fill(att, old, t, 0).unwrap();
    assert_eq!(balance(&w.svm, &t), BOUNTY, "an attestation's own lists decide what it counts");
}

/// A checksum batch: one session's request of lock3's three readings fills each entry from its own
/// response (the response's index and the list's per-request digests name it; the program
/// recomputes the list digest and checks the entry's template at that index), and each is
/// recorded in its artifact the same way. The controls: a response named for another entry, the
/// list in another order, another request's results account and bytes in an account the base
/// program does not own are refused, and nothing of them is counted. (A base-program account whose
/// head names the request at the results account's length is not enough: the request's response
/// buffer is one, `a_response_buffer_shaped_as_the_results_account_is_not_read_for_it`.)
#[test]
fn a_batch_of_checksum_readings_fills_each_entry_from_its_own_response() {
    use pqtlsn_sol_client::sentry::At;
    let mut w = World::new();
    let lock = lock3();
    let att = w.attest(&lock, 1, false).unwrap();
    w.seal(att).unwrap();
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    let names: Vec<(&str, &str, [u8; 32])> = lock.entries.iter().map(|e| (e.krate.as_str(), e.version.as_str(), e.checksum)).collect();
    let (req, digests, results) = w.fulfilled_list(&names, 0, &k.pubkey(), NOW as u64 - 5);
    let at = |index: usize| At { index, digests: digests.clone(), results };
    let fill = |w: &mut World, index: u16, at: &At| {
        let ix = w.att_ix.fill(att, w.sentry, req, t, index, at);
        w.send(&[ix], &k, &[])
    };
    assert_eq!(code(&fill(&mut w, 1, &at(0)).unwrap_err()), la::refuse::EVIDENCE, "response 0 is anyhow's, not log's");
    let mut swapped = at(1);
    swapped.digests.swap(0, 2);
    assert_eq!(code(&fill(&mut w, 1, &swapped).unwrap_err()), la::refuse::EVIDENCE, "another order is another list");
    // Another request's results account (its head names that request), and the same bytes in an
    // account the base program does not own.
    let mut theirs = w.svm.get_account(&results).unwrap().data;
    theirs[0] ^= 1;
    let (other, forged) = (unique(), unique());
    w.svm.set_account(other, account(&w.sol, 10_000_000, theirs)).unwrap();
    w.svm.set_account(forged, account(&SYSTEM, 10_000_000, w.svm.get_account(&results).unwrap().data)).unwrap();
    assert_eq!(code(&fill(&mut w, 1, &At { results: other, ..at(1) }).unwrap_err()), la::refuse::EVIDENCE, "another request's results account");
    assert_eq!(code(&fill(&mut w, 1, &At { results: forged, ..at(1) }).unwrap_err()), la::refuse::EVIDENCE, "not the base program's");
    assert_eq!(balance(&w.svm, &t), 0, "nothing counted");
    let mut cu = 0;
    for i in 0..3 {
        cu = cu.max(fill(&mut w, i as u16, &at(i)).unwrap());
    }
    println!("fill from a batch's response: {cu} CU at most");
    assert_eq!(balance(&w.svm, &t), 3 * BOUNTY, "each reading paid to the batch's requester");
    let d = w.view(&att);
    assert_eq!(View::new(&d).unwrap().state(), la::COMPLETE);
    for (i, (krate, version, _)) in names.iter().enumerate() {
        w.track(krate, version);
        let ix = w.sentry_ix().record(k.pubkey(), w.sentry, w.artifact(krate, version), req, &at(i));
        w.send(&[ix], &k, &[]).unwrap();
        let h = pqtlsn_registry_sentry::History::read(&w.svm.get_account(&w.artifact(krate, version)).unwrap().data).unwrap();
        assert_eq!((h.count, h.first.request), (1, req), "{krate} recorded from response {i}");
    }
}

/// Review F1: `Commit` sets the request's response buffer's head to the request, and its submitter
/// chooses its length, so with four requests of the lockfile's five queries a buffer of
/// `BUFFER_RECORDS` and 1,012 bytes of records is a base-program account with the results
/// account's head and length (`32 + 3 x 5 x 136`), its rows of response 3 lying wholly in the
/// committed records. `Fill` and `Record` take a results account only at the address derived for
/// the request (`create_with_seed(requester, results_seed(request), base program)`): the same bytes
/// at the buffer's address are refused and count nothing; at the derived address they count.
#[test]
fn a_response_buffer_shaped_as_the_results_account_is_not_read_for_it() {
    use pqtlsn_sol_client::sentry::At;
    const RECORDS: usize = 1_012;
    const { assert!(rq::BUFFER_RECORDS + RECORDS == rq::results_len(4, rs::N_QUERIES) && RECORDS as u32 <= rq::MAX_COMMITTED) };
    let mut w = World::new();
    let lock =
        lock_of(vec![entry("anyhow", "1.0.93", 0xa1), entry("itoa", "1.0.14", 0xd4), entry("log", "0.4.10", 0xb2), entry("serde", "1.0.215", 0xc3)]);
    let att = w.attest(&lock, 1, false).unwrap();
    w.seal(att).unwrap();
    let k = Keypair::new();
    w.svm.airdrop(&k.pubkey(), 1_000_000_000).unwrap();
    let t = token_acct(&mut w.svm, &k.pubkey(), 0);
    let names: Vec<(&str, &str, [u8; 32])> = lock.entries.iter().map(|e| (e.krate.as_str(), e.version.as_str(), e.checksum)).collect();
    let (req, digests, results) = w.fulfilled_list(&names, 0, &k.pubkey(), NOW as u64 - 5);
    // The request's response buffer under its submitter (the requester, proving itself here),
    // holding the results account's bytes: head, length and rows alike.
    let bytes = w.svm.get_account(&results).unwrap().data;
    assert_eq!(bytes.len(), rq::BUFFER_RECORDS + RECORDS);
    let buffer = pqtlsn_sol_client::Pdas { program: w.sol }.buffer(&k.pubkey(), &req);
    w.svm.set_account(buffer, account(&w.sol, 10_000_000, bytes)).unwrap();
    let at = |results: Address| At { index: 3, digests: digests.clone(), results };
    let fill = |w: &mut World, at: &At| {
        let ix = w.att_ix.fill(att, w.sentry, req, t, 3, at);
        w.send(&[ix], &k, &[])
    };
    assert_eq!(code(&fill(&mut w, &at(buffer)).unwrap_err()), la::refuse::EVIDENCE, "Fill: the response buffer is not the results account");
    let (krate, version, _) = names[3];
    w.track(krate, version);
    let record = |w: &mut World, at: &At| {
        let ix = w.sentry_ix().record(k.pubkey(), w.sentry, w.artifact(krate, version), req, at);
        w.send(&[ix], &k, &[])
    };
    assert_eq!(code(&record(&mut w, &at(buffer)).unwrap_err()), rs::refuse::NO_RESPONSE, "Record: the response buffer is not the results account");
    assert_eq!((balance(&w.svm, &t), w.history(krate, version).count), (0, 0), "nothing counted, nothing recorded");
    // The control: the same bytes at the derived address.
    fill(&mut w, &at(results)).unwrap();
    record(&mut w, &at(results)).unwrap();
    assert_eq!((balance(&w.svm, &t), w.history(krate, version).count), (BOUNTY, 1));
}
