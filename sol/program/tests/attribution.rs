//! The program's request life as the attribution build made it, run in LiteSVM against the
//! program `cargo-build-sbf` built: nothing reserves a request, one `Commit` carries the whole
//! commitment with the serving seat's endorsement and (under the check, in a pool) the bond, the
//! seat releases with a token, and a request may list several seats. Round 3 adds the engine axis,
//! `Reopen` (with the unreleasing seat struck) and the pool template in its own buffer. Each test names
//! the deviation it covers (`RESPONSE_CHECK_STUDY_2026-12-11.md` P1-P8, S1-S2; the build note's
//! section 12.3 for round 3) and drives the program only through its instructions as
//! `pqtlsn_sol_wire::ix` lays them out.
//!
//! `SOL_PQTLSN_SO` names the program to load (default `sol/target/deploy/pqtlsn_sol_program.so`).

use base64::Engine as _;
use litesvm::LiteSVM;
use pqtlsn_crypto::{aead, kdf::HashAlg, keccak::Keccak256, tls13};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_seat::jorts::JortsKey;
use pqtlsn_sol_wire::account::{self, request as rq, seat as st};
use pqtlsn_sol_wire::policy::{Engines, Mode};
use pqtlsn_sol_wire::release::{self, Endorsement};
use pqtlsn_sol_wire::{attest as wa, base58_32, context, ix, timing};
use pqtlsn_wire::statement::{Core, Release, Shared, Statement, ENGINE_ASYMMETRIC, ENGINE_AUTHENTICATED, STATEMENT_TIME_SKEW};
use pqtlsn_wire::{digest, Keccak};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

const PROGRAM: Address = Address::new_from_array([0x9d; 32]);
const SYSTEM: Address = Address::new_from_array([0; 32]);
const TOKEN_2022: Address = Address::new_from_array(base58_32(b"TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"));
const ATA_PROGRAM: Address = Address::new_from_array(base58_32(b"ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"));
const MINT: Address = Address::new_from_array(base58_32(pqtlsn_sol_token::DREGG_MINT_MAINNET.as_bytes()));
/// The builders' wallet the default build pays (mainnet's).
const BUILDER: Address = Address::new_from_array(base58_32(rq::BUILDER_OWNER_MAINNET.as_bytes()));

const GENESIS: [u8; 32] = [7; 32];
const SERVER_NAME: &[u8] = b"api.example.com";
const SPKI: [u8; 32] = [0x5a; 32];
const LINK_KEY: [u8; 32] = [0x1c; 32];
const SEAT_EXPIRY: u64 = 1_000_000;
const START_SLOT: u64 = 1_000;
const START_UNIX: i64 = 1_796_800_000;
const DEADLINE_IN: u64 = 2_000;
/// Slots between a seat's endorsement and its commit-by slot in these tests.
const COMMIT_WINDOW: u64 = 300;

const PROVER_FEE: u64 = 1_000_000;
const SEAT_FEE: u64 = 100_000;
const BUILDER_ON_PROVER: u64 = rq::builder_share(PROVER_FEE);
const BUILDER_ON_SEAT: u64 = rq::builder_share(SEAT_FEE);
const ESCROWED: u64 = PROVER_FEE + SEAT_FEE + BUILDER_ON_PROVER + BUILDER_ON_SEAT;
/// What a pool prover posts with its `Commit` of a checked request: the seat fee and its share.
const BOND: u64 = SEAT_FEE + BUILDER_ON_SEAT;
const CHECKED: u8 = rq::CHECK_TAGS;
const CHECKED_CLOSE: u8 = rq::CHECK_TAGS | rq::CHECK_CLOSE;

mod err {
    pub const WRONG_STATE: u32 = 1;
    pub const DEADLINE: u32 = 2;
    pub const STATEMENT: u32 = 3;
    pub const SIGNATURE: u32 = 5;
    pub const LEAF_USED: u32 = 6;
    pub const SATS: u32 = 9;
    pub const TOO_EARLY: u32 = 13;
    pub const SEAT_EXPIRED: u32 = 19;
    pub const PAD: u32 = 21;
    pub const TEMPLATE: u32 = 23;
    pub const MODE: u32 = 24;
    pub const BUFFER: u32 = 25;
    pub const NOT_NAMED: u32 = 27;
    pub const LOCK: u32 = 34;
    pub const SEATS: u32 = 35;
    pub const LATE: u32 = 36;
    pub const ENGINE: u32 = 37;
    pub const STRUCK: u32 = 38;
    pub const POLICY: u32 = 26;
    pub const IN_USE: u32 = 22;
    pub const KEY_USED: u32 = 28;
    pub const ATTESTATION_LAPSED: u32 = 33;
}

/// The `i`th Jorts key: seat `i`'s in `World::new` (a key is a seat's at most once). Keys 0 to 3
/// have qsag's height 10; key [`TALL`] a seat process's, `jorts::SEAT_HEIGHT` (65,536 leaves).
fn key(i: usize) -> &'static JortsKey {
    static K: [OnceLock<JortsKey>; 5] = [const { OnceLock::new() }; 5];
    let height = if i == TALL { pqtlsn_sol_wire::jorts::SEAT_HEIGHT } else { 10 };
    K[i].get_or_init(|| JortsKey::generate([i as u8 + 1; 32], [0x40 + i as u8; 20], height))
}

/// The key of a seat process's height.
const TALL: usize = 4;

const REQUEST_TEXT: &[u8] = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";

/// The encoded template of `text` with no holes.
fn template_of(text: &[u8]) -> Vec<u8> {
    [&(text.len() as u32).to_be_bytes()[..], text, &0u32.to_be_bytes()].concat()
}

/// The template list of `texts`, each with no holes.
fn list_of(texts: &[&[u8]]) -> Vec<u8> {
    texts.iter().flat_map(|t| template_of(t)).collect()
}

fn template_bytes() -> Vec<u8> {
    template_of(REQUEST_TEXT)
}

fn template() -> [u8; 32] {
    digest::template_digest(&Keccak256, &template_bytes())
}

fn price_query() -> Query {
    Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 1 << 20, true).unwrap()
}

fn http(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A JSON body of about `n` bytes with `data.price` at its end.
fn body_of(n: usize) -> String {
    let mut s = String::from("{\"meta\":{\"note\":\"");
    while s.len() + 60 < n {
        s.push_str("filler ");
    }
    s.push_str("\"},\"data\":{\"symbol\":\"DREGG\",\"price\":0.0421}}");
    s
}

/// A TLS 1.3 ChaCha20-Poly1305 record of `content` of type `ctype`, sequence `seq`, under the
/// server traffic secret `secret`: `header || ciphertext || tag`.
fn seal(secret: &[u8; 32], seq: u64, content: &[u8], ctype: u8) -> Vec<u8> {
    let (key, iv) = tls13::traffic_keys(HashAlg::Sha256, secret, 32);
    let mut inner = content.to_vec();
    inner.push(ctype);
    let header = tls13::record_aad(inner.len() + 16);
    let key: [u8; 32] = key.try_into().expect("32-byte key");
    let mut rec = header.to_vec();
    rec.extend(aead::chacha20_poly1305_seal(&key, &tls13::record_nonce(&iv, seq), &header, &inner));
    rec
}

/// `response` as the server sends it under `sats`: records of at most `size` plaintext bytes, then
/// a `close_notify` if `close`.
fn records(sats: &[u8; 32], response: &[u8], size: usize, close: bool) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = response.chunks(size).enumerate().map(|(i, c)| seal(sats, i as u64, c, 23)).collect();
    if close {
        out.push(seal(sats, out.len() as u64, &[1, 0], 21));
    }
    out
}

/// A session's results as the prover holds them: the statement the seat signs for the request,
/// the prover's pad and salt, the records it commits, and the seat's release token (the seat's).
#[derive(Clone)]
struct Session {
    sats: [u8; 32],
    pad: [u8; 32],
    salt: [u8; 32],
    statement: Vec<u8>,
    records: Vec<u8>,
    token: [u8; 32],
}

impl Session {
    fn digest(&self) -> [u8; 32] {
        Keccak256.hash(&self.statement)
    }
    /// `R`: Keccak-256 of the committed records.
    fn resp_commit(&self) -> [u8; 32] {
        Keccak256.hash(&self.records)
    }
    fn masked(&self) -> [u8; 32] {
        core::array::from_fn(|i| self.sats[i] ^ self.pad[i])
    }
    fn lock(&self) -> [u8; 32] {
        release::lock(&Keccak256, &self.token)
    }
}

/// Why a transaction failed.
#[derive(Debug)]
struct Fail {
    err: TransactionError,
    logs: Vec<String>,
}

impl Fail {
    /// The program's custom error code, if that is what failed.
    fn code(&self) -> Option<u32> {
        match self.err {
            TransactionError::InstructionError(_, InstructionError::Custom(c)) => Some(c),
            _ => None,
        }
    }
    fn instruction(&self) -> Option<&InstructionError> {
        match &self.err {
            TransactionError::InstructionError(_, e) => Some(e),
            _ => None,
        }
    }
}

/// The custom code a failed call returned; panics on success or another error.
#[track_caller]
fn code<T: std::fmt::Debug>(r: Result<T, Fail>) -> u32 {
    let f = r.expect_err("the program refuses this");
    f.code().unwrap_or_else(|| panic!("not a custom error: {:?}\n{}", f.err, f.logs.join("\n")))
}

struct SeatW {
    address: Address,
    /// Its owner's DREGG account, where `Settle` pays its seat fees.
    token: Address,
}

/// A request's terms as a test varies them.
#[derive(Clone)]
struct Terms {
    nonce: u64,
    mode: u8,
    check: u8,
    /// The provers a pool request lists ([`rq::PROVERS`]); none: any.
    provers: Vec<[u8; 32]>,
    seats: Vec<Address>,
    /// How many queries (the same one) the request asks.
    queries: usize,
    /// The requests' texts, each a hole-free template: one request record each.
    texts: Vec<&'static [u8]>,
    /// The response limits as `CreateRequest` declares them (0: the largest).
    limits: (u16, u32),
    /// `rq::ENGINES`: what the clients write for the mode unless a test says otherwise.
    engines: u8,
    /// The deadline, slots after creation.
    deadline_in: u64,
    /// `rq::ANSWER` and `rq::RECIPIENT`: public (and none) unless a test seals the answer.
    answer: u8,
    recipient: [u8; 32],
    /// `rq::SUITE`: the suite the request declares, ChaCha20-Poly1305 unless a test says otherwise.
    suite: u8,
}

struct World {
    svm: LiteSVM,
    payer: Keypair,
    requester: Keypair,
    provers: Vec<Keypair>,
    /// Every party's DREGG account, by its key.
    tokens: HashMap<Address, Address>,
    seats: Vec<SeatW>,
    builder_token: Address,
    server_id: [u8; 32],
    /// The logs of the last transaction that landed.
    logs: Vec<String>,
    /// The next Jorts leaf an endorsement here signs with (every seat's leaves start unused).
    leaf: u32,
}

fn so_path() -> PathBuf {
    std::env::var_os("SOL_PQTLSN_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_program.so"))
}

fn mint_image() -> Vec<u8> {
    // `Mint` (82) padded to an account's length, `AccountType::Mint`, then the metadata pointer
    // and an empty token metadata, as the mainnet mint carries them.
    let mut d = vec![0u8; 82];
    d[36..44].copy_from_slice(&10_000_000_000u64.to_le_bytes());
    d[44] = 6;
    d[45] = 1;
    d.resize(165, 0);
    d.push(1);
    d.extend(18u16.to_le_bytes());
    d.extend(64u16.to_le_bytes());
    d.extend([0u8; 32]);
    d.extend(MINT.to_bytes());
    let mut m = vec![0u8; 32];
    m.extend(MINT.to_bytes());
    for s in [&b"DREGG (test)"[..], b"DREGG", b""] {
        m.extend((s.len() as u32).to_le_bytes());
        m.extend(s);
    }
    m.extend(0u32.to_le_bytes());
    d.extend(19u16.to_le_bytes());
    d.extend((m.len() as u16).to_le_bytes());
    d.extend(m);
    d
}

/// An initialized DREGG account of `owner` holding `amount`.
fn token_image(owner: &Address, amount: u64) -> Vec<u8> {
    let mut d = vec![0u8; 165];
    d[..32].copy_from_slice(&MINT.to_bytes());
    d[32..64].copy_from_slice(&owner.to_bytes());
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1;
    d
}

fn pda(seeds: &[&[u8]]) -> Address {
    pda_bump(seeds).0
}

fn pda_bump(seeds: &[&[u8]]) -> (Address, u8) {
    Address::find_program_address(seeds, &PROGRAM)
}

/// The seat `owner` creates with `created` (`st::created`), and the bump of its address.
fn seat_address(owner: &Address, created: &[u8; st::CREATE_LEN]) -> (Address, u8) {
    pda_bump(&[account::SEAT_SEED, &st::digest(&Keccak256, &owner.to_bytes(), created).unwrap()])
}

fn request_address(requester: &Address, nonce: u64) -> Address {
    pda(&[account::REQUEST_SEED, requester.as_ref(), &nonce.to_le_bytes()])
}

fn escrow_address(req: &Address) -> Address {
    pda(&[account::ESCROW_SEED, req.as_ref()])
}

fn buffer_address(submitter: &Address, req: &Address) -> Address {
    let seed = rq::buffer_seed(&req.to_bytes());
    Address::create_with_seed(submitter, std::str::from_utf8(&seed).unwrap(), &PROGRAM).unwrap()
}

/// A pool request's template buffer, under its requester.
fn template_address(requester: &Address, req: &Address) -> Address {
    let seed = rq::template_seed(&req.to_bytes());
    Address::create_with_seed(requester, std::str::from_utf8(&seed).unwrap(), &PROGRAM).unwrap()
}

fn results_address(requester: &Address, req: &Address) -> Address {
    let seed = rq::results_seed(&req.to_bytes());
    let at = Address::create_with_seed(requester, std::str::from_utf8(&seed).unwrap(), &PROGRAM).unwrap();
    assert_eq!(
        at.to_bytes(),
        rq::results_address(&Sha, &PROGRAM.to_bytes(), &requester.to_bytes(), &req.to_bytes()),
        "the wire crate derives it alike"
    );
    at
}

/// The host's SHA-256, for the address `account::response` derives.
struct Sha;
impl account::Sha256 for Sha {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        pqtlsn_crypto::sha2::sha256(&parts.concat())
    }
}

fn wm(a: Address) -> AccountMeta {
    AccountMeta::new(a, false)
}
fn rm(a: Address) -> AccountMeta {
    AccountMeta::new_readonly(a, false)
}

impl World {
    /// The program loaded, every party funded, `n_seats` seats created (seat `i` with key `i`).
    fn new(n_seats: usize) -> Self {
        let mut svm = LiteSVM::new();
        let so = so_path();
        svm.add_program_from_file(PROGRAM, &so).unwrap_or_else(|e| panic!("load {}: {e:?}", so.display()));
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = START_SLOT;
        clock.unix_timestamp = START_UNIX;
        svm.set_sysvar(&clock);
        svm.set_account(MINT, Account { lamports: 10_000_000, data: mint_image(), owner: TOKEN_2022, executable: false, rent_epoch: 0 }).unwrap();
        let builder_token = Address::find_program_address(&[BUILDER.as_ref(), TOKEN_2022.as_ref(), MINT.as_ref()], &ATA_PROGRAM).0;
        // The associated account image: a plain account, `AccountType::Account`, `ImmutableOwner`.
        let mut image = token_image(&BUILDER, 0);
        image.extend([2, 7, 0, 0, 0]);
        svm.set_account(builder_token, Account { lamports: 10_000_000, data: image, owner: TOKEN_2022, executable: false, rent_epoch: 0 }).unwrap();
        let mut world = World {
            svm,
            payer: Keypair::new(),
            requester: Keypair::new(),
            provers: vec![Keypair::new(), Keypair::new(), Keypair::new()],
            tokens: HashMap::new(),
            seats: Vec::new(),
            builder_token,
            server_id: digest::server_id(&Keccak256, SERVER_NAME, &SPKI).unwrap(),
            logs: Vec::new(),
            leaf: 0,
        };
        let keys: Vec<Address> = [&world.payer, &world.requester].into_iter().chain(&world.provers).map(Keypair::pubkey).collect();
        for k in keys {
            world.svm.airdrop(&k, 10_000_000_000).unwrap();
            world.token_for(k, 100_000_000);
        }
        for i in 0..n_seats {
            world.add_seat(i);
        }
        world
    }

    /// A DREGG account for `owner` holding `amount`, remembered as its.
    fn token_for(&mut self, owner: Address, amount: u64) -> Address {
        let a = Address::new_unique();
        self.svm
            .set_account(a, Account { lamports: 10_000_000, data: token_image(&owner, amount), owner: TOKEN_2022, executable: false, rent_epoch: 0 })
            .unwrap();
        self.tokens.insert(owner, a);
        a
    }

    /// A seat with Jorts key `k`, created by a fresh owner.
    fn add_seat(&mut self, k: usize) -> Address {
        self.add_seat_expiring(k, SEAT_EXPIRY)
    }

    /// A seat with Jorts key `k` whose key expires at slot `expiry`, created by a fresh owner.
    fn add_seat_expiring(&mut self, k: usize, expiry: u64) -> Address {
        self.add_seat_by(&Keypair::new(), k, expiry).unwrap().0
    }

    /// `CreateSeat` by `owner` with Jorts key `k` expiring at `expiry`, the bump of the seat's
    /// address in the data: the seat and the compute units it took.
    fn add_seat_by(&mut self, owner: &Keypair, k: usize, expiry: u64) -> Result<(Address, u64), Fail> {
        self.svm.airdrop(&owner.pubkey(), 10_000_000_000).unwrap();
        let pk = key(k).public_key();
        let created = st::created(&GENESIS, &pk, key(k).height() as u8, expiry, &LINK_KEY);
        let (address, bump) = seat_address(&owner.pubkey(), &created);
        let record = pda(&[account::KEY_SEED, &pk[..20], &pk[20..]]);
        let ixn = Instruction {
            program_id: PROGRAM,
            accounts: vec![AccountMeta::new(owner.pubkey(), true), wm(address), wm(record), rm(SYSTEM)],
            data: ix::create_seat(&created, bump).to_vec(),
        };
        let cu = self.send(&[ixn], &[owner])?;
        let token = self.token_for(owner.pubkey(), 0);
        self.seats.push(SeatW { address, token });
        Ok((address, cu))
    }

    fn send(&mut self, ixs: &[Instruction], signers: &[&Keypair]) -> Result<u64, Fail> {
        let budget = solana_compute_budget_interface::ComputeBudgetInstruction::set_compute_unit_limit(1_400_000);
        let all: Vec<Instruction> = std::iter::once(budget).chain(ixs.iter().cloned()).collect();
        let mut keys: Vec<&Keypair> = vec![&self.payer];
        keys.extend(signers.iter().copied().filter(|s| s.pubkey() != self.payer.pubkey()));
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &keys, self.svm.latest_blockhash());
        match self.svm.send_transaction(tx) {
            Ok(m) => {
                self.logs = m.logs;
                Ok(m.compute_units_consumed)
            }
            // A failed transaction's instruction index counts the compute-budget one: the
            // program's instructions are from 1.
            Err(e) => Err(Fail { err: e.err, logs: e.meta.logs }),
        }
    }

    fn now(&self) -> (u64, i64) {
        let c: solana_clock::Clock = self.svm.get_sysvar();
        (c.slot, c.unix_timestamp)
    }

    /// To slot `slot`, the cluster's clock with it: [`timing::SLOWEST_SLOT_MS`] a slot from the
    /// start, the slot time the program's bounds in seconds assume.
    fn warp(&mut self, slot: u64) {
        self.svm.warp_to_slot(slot);
        let mut clock: solana_clock::Clock = self.svm.get_sysvar();
        clock.unix_timestamp = START_UNIX + (timing::at_most_ms(slot - START_SLOT) / 1000) as i64;
        self.svm.set_sysvar(&clock);
    }

    fn data(&self, a: &Address) -> Vec<u8> {
        self.svm.get_account(a).map(|a| a.data).unwrap_or_default()
    }

    fn state(&self, req: &Address) -> u8 {
        self.data(req)[rq::STATE]
    }

    fn balance(&self, a: &Address) -> u64 {
        let d = self.data(a);
        if d.is_empty() {
            0
        } else {
            u64::from_le_bytes(d[64..72].try_into().unwrap())
        }
    }

    fn token(&self, who: &Address) -> Address {
        self.tokens[who]
    }

    fn seat(&self, i: usize) -> Address {
        self.seats[i].address
    }

    fn terms(&self, nonce: u64) -> Terms {
        Terms {
            nonce,
            mode: rq::MODE_POOL,
            check: 0,
            provers: vec![],
            seats: vec![self.seat(0)],
            queries: 1,
            texts: vec![REQUEST_TEXT],
            limits: (0, 0),
            engines: Engines::default_for(Mode::Pool) as u8,
            deadline_in: DEADLINE_IN,
            answer: rq::ANSWER_PUBLIC,
            recipient: [0; 32],
            suite: rq::SUITE_CHACHA20_POLY1305,
        }
    }

    /// `CreateRequest` of `t` by the world's requester, its seats the accounts after
    /// `builder_token`; a pool request's template uploaded into its template buffer first.
    fn create(&mut self, t: &Terms) -> Result<Address, Fail> {
        let req = request_address(&self.requester.pubkey(), t.nonce);
        if t.mode == rq::MODE_POOL {
            self.upload_template(&req, &list_of(&t.texts))?;
        }
        if t.texts.len() > 1 {
            self.make_results(&req, rq::results_len(t.texts.len(), t.queries))?;
        }
        self.create_only(t)
    }

    /// The requester makes `req`'s results account of `len` bytes (unless it exists).
    fn make_results(&mut self, req: &Address, len: usize) -> Result<Address, Fail> {
        let requester = self.requester.insecure_clone();
        let results = results_address(&requester.pubkey(), req);
        if self.data(&results).is_empty() {
            self.make_buffer(&requester, results, &rq::results_seed(&req.to_bytes()), len)?;
        }
        Ok(results)
    }

    /// The requester makes `req`'s template buffer and writes `template` into it.
    fn upload_template(&mut self, req: &Address, template: &[u8]) -> Result<Address, Fail> {
        let requester = self.requester.insecure_clone();
        let buffer = template_address(&requester.pubkey(), req);
        // A refused `CreateRequest` leaves its buffer, written again here.
        if self.data(&buffer).is_empty() {
            self.make_buffer(&requester, buffer, &rq::template_seed(&req.to_bytes()), rq::BUFFER_HEAD + template.len())?;
        }
        for (i, chunk) in template.chunks(800).enumerate() {
            self.write_to(&requester, req, buffer, (i * 800) as u32, chunk)?;
        }
        Ok(buffer)
    }

    /// `CreateRequest` of `t`, a pool request's template buffer already written.
    fn create_only(&mut self, t: &Terms) -> Result<Address, Fail> {
        let ixn = self.create_ix(t);
        let requester = self.requester.insecure_clone();
        self.send(&[ixn], &[&requester])?;
        Ok(request_address(&requester.pubkey(), t.nonce))
    }

    /// The `CreateRequest` instruction of `t` by the world's requester.
    fn create_ix(&self, t: &Terms) -> Instruction {
        let q = price_query().encode().repeat(t.queries);
        let c = ix::CreateRequest {
            nonce: t.nonce,
            prover_fee: if t.mode == rq::MODE_POOL { PROVER_FEE } else { 0 },
            seat_fee: SEAT_FEE,
            deadline_slot: self.now().0 + t.deadline_in,
            mode: t.mode,
            prover_pay: rq::PAY_ON_ANSWER,
            check: t.check,
            engines: t.engines,
            answer: t.answer,
            suite: t.suite,
            recipient: t.recipient,
            n_requests: t.texts.len() as u8,
            max_response_records: t.limits.0,
            max_response_bytes: t.limits.1,
            provers: &t.provers,
            spki_sha256: SPKI,
            server_name: SERVER_NAME,
            template: rq::list_digest(&Keccak256, &list_of(&t.texts)).map_or([0; 32], |d| d.0),
            url: b"https://api.example.com/v1/price?symbol=DREGG",
            query: &q[..],
        };
        let requester = self.requester.insecure_clone();
        let (req, request) = pda_bump(&[account::REQUEST_SEED, requester.pubkey().as_ref(), &t.nonce.to_le_bytes()]);
        let escrow = pda_bump(&[account::ESCROW_SEED, req.as_ref()]).1;
        let mut data = vec![0u8; c.len()];
        c.encode(ix::RequestBumps { request, escrow }, &mut data).unwrap();
        let mut accounts = vec![
            AccountMeta::new(self.payer.pubkey(), true),
            AccountMeta::new_readonly(requester.pubkey(), true),
            wm(req),
            wm(escrow_address(&req)),
            wm(self.token(&requester.pubkey())),
            rm(MINT),
            rm(TOKEN_2022),
            rm(SYSTEM),
            rm(self.builder_token),
        ];
        if t.mode == rq::MODE_POOL {
            accounts.push(wm(template_address(&requester.pubkey(), &req)));
        }
        if t.texts.len() > 1 {
            accounts.push(wm(results_address(&requester.pubkey(), &req)));
        }
        accounts.extend(t.seats.iter().map(|s| rm(*s)));
        Instruction { program_id: PROGRAM, accounts, data }
    }

    /// The session prover `p` runs for `req` with seat `seat` under `engine`: its statement (the
    /// v2 context names `p` and `seat`) and the records `recs` makes under its secret.
    fn session(&self, req: &Address, p: &Address, seat: &Address, engine: u8, tag: u8, recs: impl Fn(&[u8; 32]) -> Vec<Vec<u8>>) -> Session {
        self.session_at(self.now().1 as u64, req, p, seat, engine, tag, recs)
    }

    /// [`World::session`] with the statement's time `time_unix`.
    #[allow(clippy::too_many_arguments)]
    fn session_at(
        &self,
        time_unix: u64,
        req: &Address,
        p: &Address,
        seat: &Address,
        engine: u8,
        tag: u8,
        recs: impl Fn(&[u8; 32]) -> Vec<Vec<u8>>,
    ) -> Session {
        let sats = Keccak256.hashv(&[b"sats", &[tag], &req.to_bytes(), &p.to_bytes()]);
        let pad = Keccak256.hashv(&[b"pad", &sats]);
        let salt = Keccak256.hashv(&[b"salt", &sats]);
        let token = Keccak256.hashv(&[b"token", &sats]);
        let shared = Shared {
            core: Core {
                sid: [tag; 32],
                context: context::context(&Keccak256, &PROGRAM.to_bytes(), &GENESIS, &req.to_bytes(), &p.to_bytes(), &seat.to_bytes()),
                time_unix,
                group: 0x0202,
                suite: 0x1303,
                server_id: self.server_id,
                template: self.data(req).get(rq::TEMPLATE..rq::TEMPLATE + 32).map_or(template(), |t| t.try_into().unwrap()),
                req_commit: [0x22; 32],
                sats_commit: digest::sats_commitment(&Keccak256, &sats),
                cats_commit: digest::cats_commitment(&Keccak256, &Keccak256.hashv(&[b"cats", &sats])),
                seat_keys: [0x44; 32],
                share_root: [0x33; 32],
            },
            engine,
            binding: 0,
            split: 0,
            seats: 1,
            threshold: 1,
            transcript_id: [0x11; 32],
            release: Release::Deferred { pad_commit: digest::pad_commitment(&Keccak256, &pad, &salt) },
        };
        Session { sats, pad, salt, statement: Statement::Shared(shared).to_bytes().to_vec(), records: recs(&sats).concat(), token }
    }

    /// An honest session's: a small JSON answer in one record, with or without `close_notify`.
    fn honest(&self, req: &Address, p: &Address, seat: &Address, tag: u8, close: bool) -> Session {
        self.session(req, p, seat, ENGINE_AUTHENTICATED, tag, |s| records(s, &http("{\"data\":{\"price\":42}}"), 1 << 14, close))
    }

    /// What a seat signs for `s` of `req` as it stands now (its instance), served by `seat`: the
    /// records `s` commits, and a commit-by slot [`COMMIT_WINDOW`] ahead, at most the deadline.
    fn endorsement(&self, req: &Address, seat: &Address, s: &Session) -> Endorsement {
        let d = self.data(req);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        Endorsement {
            program_id: PROGRAM.to_bytes(),
            request: req.to_bytes(),
            instance: at(rq::CREATED_SLOT),
            attempt: u32::from_le_bytes(d[rq::ATTEMPT..rq::ATTEMPT + 4].try_into().unwrap()),
            seat: seat.to_bytes(),
            statement_digest: s.digest(),
            resp_commit: s.resp_commit(),
            lock: s.lock(),
            commit_by: (self.now().0 + COMMIT_WINDOW).min(at(rq::DEADLINE_SLOT)),
        }
    }

    /// `e` signed with Jorts key `k` on the next unused leaf, as the buffer carries it; and the leaf.
    fn sign(&mut self, k: usize, e: &Endorsement) -> (Vec<u8>, u32) {
        let leaf = self.leaf;
        self.leaf += 1;
        let sig = key(k).sign(leaf, &e.digest(&Keccak256), &[leaf as u8; 20]).unwrap();
        (e.in_buffer(&sig).unwrap().to_vec(), leaf)
    }

    /// Seat `i`'s honest endorsement of `s` for `req`.
    fn endorse(&mut self, i: usize, req: &Address, s: &Session) -> Vec<u8> {
        let e = self.endorsement(req, &self.seat(i), s);
        self.sign(i, &e).0
    }

    /// `p` makes its buffer for `req` (a transfer of its rent and `AllocateWithSeed`) and writes
    /// `endorsement` and `records` into it, a few hundred bytes a transaction.
    fn upload(&mut self, p: &Keypair, req: &Address, endorsement: &[u8], records: &[u8]) -> Result<Address, Fail> {
        let buffer = buffer_address(&p.pubkey(), req);
        self.make_buffer(p, buffer, &rq::buffer_seed(&req.to_bytes()), rq::BUFFER_RECORDS + records.len())?;
        let body = [endorsement, records].concat();
        for (i, chunk) in body.chunks(800).enumerate() {
            self.write(p, req, (i * 800) as u32, chunk)?;
        }
        Ok(buffer)
    }

    /// `p` makes the program's account `buffer` of `len` bytes at `create_with_seed(p, seed)`: a
    /// transfer of its rent and `AllocateWithSeed`.
    fn make_buffer(&mut self, p: &Keypair, buffer: Address, seed: &[u8; 32], len: usize) -> Result<u64, Fail> {
        let rent = self.svm.minimum_balance_for_rent_exemption(len);
        let fund = Instruction {
            program_id: SYSTEM,
            accounts: vec![AccountMeta::new(p.pubkey(), true), wm(buffer)],
            data: [&2u32.to_le_bytes()[..], &rent.to_le_bytes()].concat(),
        };
        let alloc = Instruction {
            program_id: SYSTEM,
            accounts: vec![wm(buffer), AccountMeta::new_readonly(p.pubkey(), true)],
            data: [
                &9u32.to_le_bytes()[..],
                p.pubkey().as_ref(),
                &(seed.len() as u64).to_le_bytes(),
                seed,
                &(len as u64).to_le_bytes(),
                PROGRAM.as_ref(),
            ]
            .concat(),
        };
        self.send(&[fund, alloc], &[p])
    }

    fn write(&mut self, p: &Keypair, req: &Address, offset: u32, bytes: &[u8]) -> Result<u64, Fail> {
        self.write_to(p, req, buffer_address(&p.pubkey(), req), offset, bytes)
    }

    /// `Write` by `p` into `buffer` for `req`.
    fn write_to(&mut self, p: &Keypair, req: &Address, buffer: Address, offset: u32, bytes: &[u8]) -> Result<u64, Fail> {
        let mut data = vec![0u8; 5 + bytes.len()];
        ix::write(&mut data, offset, bytes).unwrap();
        let accounts = vec![AccountMeta::new_readonly(p.pubkey(), true), rm(*req), wm(buffer)];
        self.send(&[Instruction { program_id: PROGRAM, accounts, data }], &[p])
    }

    /// `Commit` of `s` by `p` with seat account `seat`; with the bond's accounts if `bonded`.
    fn commit_ix(&self, p: &Address, req: &Address, seat: &Address, s: &Session, bonded: bool) -> Instruction {
        let mut data = vec![0u8; ix::COMMIT_LEN];
        ix::commit(&mut data, &s.statement, &s.pad, &s.salt).unwrap();
        let record = pda(&[wa::ATTEST_SEED, seat.as_ref()]);
        let mut accounts = vec![AccountMeta::new_readonly(*p, true), wm(*req), wm(*seat), rm(record), wm(buffer_address(p, req))];
        if bonded {
            accounts.extend([wm(self.token(p)), wm(escrow_address(req)), rm(MINT), rm(TOKEN_2022)]);
        }
        Instruction { program_id: PROGRAM, accounts, data }
    }

    fn commit(&mut self, p: &Keypair, req: &Address, seat: &Address, s: &Session, bonded: bool) -> Result<u64, Fail> {
        let ixn = self.commit_ix(&p.pubkey(), req, seat, s, bonded);
        self.send(&[ixn], &[p])
    }

    /// `p`'s whole commitment of `s`, endorsed honestly by seat `i`: upload, then `Commit`.
    fn serve(&mut self, i: usize, p: &Keypair, req: &Address, s: &Session, bonded: bool) -> Result<u64, Fail> {
        let e = self.endorse(i, req, s);
        self.upload(p, req, &e, &s.records)?;
        let seat = self.seat(i);
        self.commit(p, req, &seat, s, bonded)
    }

    /// `p` writes `endorsement` and `records` over its buffer for `req` again.
    fn rewrite(&mut self, p: &Keypair, req: &Address, endorsement: &[u8], records: &[u8]) {
        let body = [endorsement, records].concat();
        for (i, chunk) in body.chunks(800).enumerate() {
            self.write(p, req, (i * 800) as u32, chunk).unwrap();
        }
    }

    fn release_ix(&self, req: &Address, seat: &Address, masked: &[u8; 32], token: &[u8; 32]) -> Instruction {
        let accounts = vec![AccountMeta::new_readonly(self.payer.pubkey(), true), wm(*req), rm(*seat)];
        Instruction { program_id: PROGRAM, accounts, data: ix::release(masked, token).to_vec() }
    }

    fn release(&mut self, req: &Address, seat: &Address, masked: &[u8; 32], token: &[u8; 32]) -> Result<u64, Fail> {
        let ixn = self.release_ix(req, seat, masked, token);
        self.send(&[ixn], &[])
    }

    fn open_ix(&self, req: &Address, budget: u32) -> Instruction {
        let d = self.data(req);
        let buffer = Address::new_from_array(d[rq::BUFFER..rq::BUFFER + 32].try_into().unwrap());
        let mut accounts = vec![AccountMeta::new_readonly(self.payer.pubkey(), true), wm(*req), rm(buffer)];
        if d[rq::N_REQUESTS] > 1 {
            accounts.push(wm(results_address(&self.requester.pubkey(), req)));
        }
        Instruction { program_id: PROGRAM, accounts, data: ix::open(budget).to_vec() }
    }

    /// Anyone opens `req` to its conclusion.
    fn open(&mut self, req: &Address) {
        for _ in 0..64 {
            if self.state(req) != rq::RELEASED {
                return;
            }
            let ixn = self.open_ix(req, ix::open_budget(self.data(req)[rq::SUITE], 1));
            self.send(&[ixn], &[]).unwrap();
        }
        panic!("open did not conclude");
    }

    /// `Settle` of `req`, naming `seat` and paying a prover at `prover`'s account.
    fn settle(&mut self, req: &Address, seat: &Address, prover: &Address) -> Result<u64, Fail> {
        let ixn = self.settle_ix(req, seat, prover);
        self.send(&[ixn], &[])
    }

    /// `CloseBuffer` of `submitter`'s buffer for `req`, the submitter signing if `by` is it.
    fn close_buffer(&mut self, req: &Address, submitter: &Address, by: Option<&Keypair>) -> Result<u64, Fail> {
        self.close_buffer_at(req, buffer_address(submitter, req), submitter, by)
    }

    /// `CloseBuffer` of `buffer`, made by `submitter` for `req`.
    fn close_buffer_at(&mut self, req: &Address, buffer: Address, submitter: &Address, by: Option<&Keypair>) -> Result<u64, Fail> {
        let accounts = vec![wm(*req), wm(buffer), AccountMeta::new(*submitter, by.is_some())];
        let signers: Vec<&Keypair> = by.into_iter().collect();
        self.send(&[Instruction { program_id: PROGRAM, accounts, data: vec![ix::CLOSE_BUFFER] }], &signers)
    }

    /// `CloseRequest` of settled `req` by its requester (with a pool request's template buffer).
    fn close_request(&mut self, req: &Address) -> Result<u64, Fail> {
        let requester = self.requester.insecure_clone();
        let mut accounts = vec![
            AccountMeta::new_readonly(requester.pubkey(), true),
            wm(*req),
            wm(escrow_address(req)),
            wm(self.token(&requester.pubkey())),
            rm(MINT),
            rm(TOKEN_2022),
            wm(self.payer.pubkey()),
        ];
        if self.data(req)[rq::MODE] == rq::MODE_POOL {
            accounts.push(wm(template_address(&requester.pubkey(), req)));
        }
        if self.data(req)[rq::N_REQUESTS] > 1 {
            accounts.push(wm(results_address(&requester.pubkey(), req)));
        }
        self.send(&[Instruction { program_id: PROGRAM, accounts, data: vec![ix::CLOSE_REQUEST] }], &[&requester])
    }

    /// `Reopen` of `req`, the bond (if any) back to `prover`'s DREGG account.
    fn reopen_ix(&self, req: &Address, prover: &Address) -> Instruction {
        let accounts = vec![wm(*req), wm(escrow_address(req)), wm(self.token(prover)), rm(MINT), rm(TOKEN_2022)];
        Instruction { program_id: PROGRAM, accounts, data: vec![ix::REOPEN] }
    }

    fn reopen(&mut self, req: &Address, prover: &Address) -> Result<u64, Fail> {
        let ixn = self.reopen_ix(req, prover);
        self.send(&[ixn], &[])
    }

    /// Whether `ixn` would land now, without landing it.
    fn lands(&mut self, ixn: Instruction) -> Result<(), u32> {
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(&[ixn], Some(&self.payer.pubkey()), &[&self.payer], self.svm.latest_blockhash());
        match self.svm.simulate_transaction(tx) {
            Ok(_) => Ok(()),
            Err(e) => match e.err {
                TransactionError::InstructionError(_, InstructionError::Custom(c)) => Err(c),
                other => panic!("not a custom error: {other:?}"),
            },
        }
    }

    /// What simulating `ixs` (under the 1.4M limit, as `send` asks) says, as the stock client's
    /// `Open` budget search reads it (`pqtlsn_sol_seat::opening::Sim`).
    fn simulate(&mut self, ixs: &[Instruction]) -> pqtlsn_sol_seat::opening::Sim {
        use pqtlsn_sol_seat::opening::Sim;
        let budget = solana_compute_budget_interface::ComputeBudgetInstruction::set_compute_unit_limit(1_400_000);
        let all: Vec<Instruction> = std::iter::once(budget).chain(ixs.iter().cloned()).collect();
        self.svm.expire_blockhash();
        let tx = Transaction::new_signed_with_payer(&all, Some(&self.payer.pubkey()), &[&self.payer], self.svm.latest_blockhash());
        match self.svm.simulate_transaction(tx) {
            Ok(i) => Sim::Units(i.meta.compute_units_consumed),
            Err(e)
                if e.meta.logs.iter().any(|l| l.contains("exceeded CUs meter"))
                    || e.err == TransactionError::InstructionError(1, InstructionError::ComputationalBudgetExceeded) =>
            {
                Sim::OutOfUnits
            }
            Err(e) => Sim::Refused(format!("{:?}", e.err)),
        }
    }

    fn settle_ix(&self, req: &Address, seat: &Address, prover: &Address) -> Instruction {
        let owner_token = self.seats.iter().find(|s| s.address == *seat).map_or(self.seats[0].token, |s| s.token);
        let accounts = vec![
            wm(*req),
            wm(escrow_address(req)),
            rm(*seat),
            wm(self.token(prover)),
            wm(self.token(&self.requester.pubkey())),
            wm(owner_token),
            rm(MINT),
            rm(TOKEN_2022),
            wm(self.builder_token),
        ];
        Instruction { program_id: PROGRAM, accounts, data: vec![ix::SETTLE] }
    }

    /// Past the release window of committed `req` and its deadline: where `Settle` expires it.
    fn past_release_end_and_deadline(&mut self, req: &Address) {
        let end = rq::release_end(self.slot_at(req, rq::COMMIT_BY)) + 1;
        let deadline = self.slot_at(req, rq::DEADLINE_SLOT);
        self.warp(end.max(deadline));
    }

    /// The `u64` at `at` in `req`'s account.
    fn slot_at(&self, req: &Address, at: usize) -> u64 {
        u64::from_le_bytes(self.data(req)[at..at + 8].try_into().unwrap())
    }

    /// Past the release window of committed `req`.
    fn past_release_end(&mut self, req: &Address) {
        let d = self.data(req);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        self.warp(rq::release_end(at(rq::COMMIT_BY)) + 1);
    }

    /// Whether seat `seat`'s account has `leaf` marked taken.
    fn leaf_taken(&self, seat: &Address, leaf: u32) -> bool {
        st::leaf_used(&self.data(seat), leaf).expect("a seat and one of its leaves")
    }

    /// The balances settlement moves: `prover`'s, the requester's, each seat owner's, the
    /// builders', and `req`'s escrow.
    fn books(&self, req: &Address, prover: &Address) -> Vec<u64> {
        let mut b = vec![self.balance(&self.token(prover)), self.balance(&self.token(&self.requester.pubkey()))];
        b.extend(self.seats.iter().map(|s| self.balance(&s.token)));
        b.push(self.balance(&self.builder_token));
        b.push(self.balance(&escrow_address(req)));
        b
    }

    /// Settle `req` and return what `prover`, the requester, each seat's owner and the builders
    /// were paid; the escrow ends empty and every unit it held is paid out.
    fn settle_books(&mut self, req: &Address, seat: &Address, prover: &Address) -> Vec<u64> {
        let before = self.books(req, prover);
        self.settle(req, seat, prover).unwrap();
        let after = self.books(req, prover);
        let n = before.len();
        assert_eq!(after[n - 1], 0, "the escrow paid out");
        let paid: Vec<u64> = (0..n - 1).map(|i| after[i] - before[i]).collect();
        assert_eq!(paid.iter().sum::<u64>(), before[n - 1], "the payments are what the escrow held");
        paid
    }
}

fn result_code(d: &[u8]) -> u32 {
    u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap())
}

/// The events of `logs` (`sol_log_data`), each its parts decoded and joined.
fn events(logs: &[String]) -> Vec<Vec<u8>> {
    let b64 = base64::engine::general_purpose::STANDARD;
    logs.iter().filter_map(|l| l.strip_prefix("Program data: ")).map(|l| l.split(' ').flat_map(|p| b64.decode(p).unwrap()).collect()).collect()
}

const UNRELEASED: &[u8] = b"pqtlsn/unreleased";

// ---------------------------------------------------------------------------------------------
// P6: a fabricated commit.

/// P6: a `Commit` the serving seat did not endorse is refused and moves nothing: no endorsement,
/// one by another key, and a valid endorsement of another statement, request, submitter or seat.
/// The request stays open, no leaf is taken, the bond stays with the prover, the buffer's head
/// stays zero; the honest commitment then lands in the same world.
#[test]
fn p6_a_commit_the_seat_did_not_endorse_is_refused_and_moves_nothing() {
    let mut w = World::new(2);
    let (a, b) = (w.seat(0), w.seat(1));
    let p = w.provers[0].insecure_clone();
    let q = w.provers[1].insecure_clone();
    let req = w.create(&Terms { check: CHECKED, seats: vec![a, b], ..w.terms(1) }).unwrap();
    let other = w.create(&Terms { check: CHECKED, ..w.terms(2) }).unwrap();
    let s = w.honest(&req, &p.pubkey(), &a, 1, true);
    let first_leaf = w.leaf;
    // (what, the endorsement's bytes in the buffer, the refusal)
    // No endorsement at all: its commit-by slot reads as 0, LATE before anything else.
    let mut cases: Vec<(&str, Vec<u8>, u32)> = vec![("no endorsement", vec![0u8; release::ENDORSEMENT_LEN], err::LATE)];
    let e = w.endorsement(&req, &a, &s);
    cases.push((
        "a lock and commit-by slot with no signature",
        e.in_buffer(&[0u8; pqtlsn_sol_wire::jorts::sig_len(10)]).unwrap().to_vec(),
        err::SIGNATURE,
    ));
    // The seat's own signature with a byte after it in the field's padding: one encoding only.
    let mut padded = w.sign(0, &e).0;
    padded[40 + pqtlsn_sol_wire::jorts::sig_len(10)] = 1;
    cases.push(("the seat's signature with bytes in the padding after it", padded, err::SIGNATURE));
    cases.push(("signed by a key no listed seat holds", w.sign(2, &e).0, err::SIGNATURE));
    cases.push(("signed by the other listed seat's key", w.sign(1, &e).0, err::SIGNATURE));
    let s2 = w.honest(&req, &p.pubkey(), &a, 2, true);
    cases.push(("an endorsement of another statement", w.sign(0, &w.endorsement(&req, &a, &s2)).0, err::SIGNATURE));
    cases.push(("an endorsement for another request", w.sign(0, &w.endorsement(&other, &a, &s)).0, err::SIGNATURE));
    cases.push(("an endorsement naming the other seat", w.sign(0, &w.endorsement(&req, &b, &s)).0, err::SIGNATURE));
    // The seat's signature beside a lock the prover chose (one whose token it knows).
    let mut swapped = w.sign(0, &e).0;
    swapped[..32].copy_from_slice(&release::lock(&Keccak256, &[9; 32]));
    cases.push(("the seat's signature with another release lock", swapped, err::SIGNATURE));
    w.upload(&p, &req, &cases[0].1, &s.records).unwrap();
    let tokens = w.balance(&w.token(&p.pubkey()));
    for (what, endorsement, want) in &cases {
        w.write(&p, &req, 0, endorsement).unwrap();
        let r = w.commit(&p, &req, &a, &s, true);
        assert!(r.is_err(), "{what}: committed");
        assert_eq!(code(r), *want, "{what}");
        assert_eq!(w.state(&req), rq::OPEN, "{what}");
        assert_eq!(w.data(&buffer_address(&p.pubkey(), &req))[..32], [0; 32], "{what}: the buffer is not taken");
        assert_eq!(w.balance(&w.token(&p.pubkey())), tokens, "{what}: no bond moved");
    }
    for leaf in first_leaf..w.leaf {
        assert!(!w.leaf_taken(&a, leaf) && !w.leaf_taken(&b, leaf), "leaf {leaf} untaken");
    }
    // A valid endorsement of `s` for prover `p`, presented by another submitter `q` with `p`'s
    // statement: the statement's context names `p`.
    let good = w.endorse(0, &req, &s);
    w.upload(&q, &req, &good, &s.records).unwrap();
    assert_eq!(code(w.commit(&q, &req, &a, &s, true)), err::STATEMENT, "another submitter's statement");
    // The same statement and endorsement, from its own submitter: committed.
    w.write(&p, &req, 0, &good).unwrap();
    w.commit(&p, &req, &a, &s, true).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::COMMITTED);
    assert_eq!(w.balance(&w.token(&p.pubkey())), tokens - BOND, "the bond is posted with the commitment");
    assert!(w.leaf_taken(&a, w.leaf - 1), "the endorsement's leaf is taken");
    assert_eq!(d[rq::SEAT..rq::SEAT + 32], a.to_bytes());
    assert_eq!(d[rq::RELEASE_LOCK..rq::RELEASE_LOCK + 32], s.lock());
}

// ---------------------------------------------------------------------------------------------
// P8 and the race: nothing reserves a request.

/// P8: a sitter that makes and fills a buffer for a request, and one whose `Commit` fails, holds
/// nothing: another prover's `Commit` lands in the next transaction. Nobody but the sitter can
/// undo its upload while the request is open; once the request is committed anyone closes it.
#[test]
fn p8_a_sitter_holds_nothing_the_next_commit_lands() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let (sitter, p) = (w.provers[0].insecure_clone(), w.provers[1].insecure_clone());
    let req = w.create(&w.terms(10)).unwrap();
    // The sitter uploads a whole endorsed session and sends a `Commit` whose pad does not open
    // the statement's pad commitment.
    let s = w.honest(&req, &sitter.pubkey(), &a, 10, true);
    let e = w.endorse(0, &req, &s);
    w.upload(&sitter, &req, &e, &s.records).unwrap();
    let wrong = Session { pad: [0x5a; 32], ..s.clone() };
    assert_eq!(code(w.commit(&sitter, &req, &a, &wrong, false)), err::PAD);
    assert_eq!(w.state(&req), rq::OPEN);
    // A stranger cannot close the sitter's upload while the request is open (nor the sitter's
    // honest neighbour anyone's).
    let e = w.close_buffer(&req, &sitter.pubkey(), None).unwrap_err();
    assert_eq!(e.instruction(), Some(&InstructionError::MissingRequiredSignature));
    let t = w.honest(&req, &p.pubkey(), &a, 11, true);
    w.serve(0, &p, &req, &t, false).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], &d[rq::SUBMITTER..rq::SUBMITTER + 32]), (rq::COMMITTED, &p.pubkey().to_bytes()[..]));
    // The sitter's buffer is an orphan now: anyone closes it, its rent to the sitter.
    let lamports = w.svm.get_balance(&sitter.pubkey()).unwrap();
    let rent = w.svm.get_balance(&buffer_address(&sitter.pubkey(), &req)).unwrap();
    w.close_buffer(&req, &sitter.pubkey(), None).unwrap();
    assert_eq!(w.svm.get_balance(&sitter.pubkey()).unwrap(), lamports + rent);
}

/// The race: two provers hold valid endorsed sessions. The first `Commit` lands; the second fails
/// with WRONG_STATE, its bond and its endorsement's leaf unmoved, and its buffer closes at once.
#[test]
fn race_the_second_commit_fails_and_moves_nothing() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let (p, q) = (w.provers[0].insecure_clone(), w.provers[1].insecure_clone());
    let req = w.create(&Terms { check: CHECKED_CLOSE, ..w.terms(20) }).unwrap();
    let s = w.honest(&req, &p.pubkey(), &a, 20, true);
    let t = w.honest(&req, &q.pubkey(), &a, 21, true);
    let es = w.endorse(0, &req, &s);
    let (et, t_leaf) = {
        let e = w.endorsement(&req, &a, &t);
        w.sign(0, &e)
    };
    w.upload(&p, &req, &es, &s.records).unwrap();
    w.upload(&q, &req, &et, &t.records).unwrap();
    let (pt, qt) = (w.balance(&w.token(&p.pubkey())), w.balance(&w.token(&q.pubkey())));
    w.commit(&p, &req, &a, &s, true).unwrap();
    assert_eq!(code(w.commit(&q, &req, &a, &t, true)), err::WRONG_STATE);
    assert_eq!(w.balance(&w.token(&p.pubkey())), pt - BOND);
    assert_eq!(w.balance(&w.token(&q.pubkey())), qt, "the loser's bond did not move");
    assert!(!w.leaf_taken(&a, t_leaf), "the loser's endorsement's leaf is not taken");
    assert_eq!(w.balance(&escrow_address(&req)), ESCROWED + BOND);
    let lamports = w.svm.get_balance(&q.pubkey()).unwrap();
    let rent = w.svm.get_balance(&buffer_address(&q.pubkey(), &req)).unwrap();
    w.close_buffer(&req, &q.pubkey(), None).unwrap();
    assert_eq!(w.svm.get_balance(&q.pubkey()).unwrap(), lamports + rent, "the loser's rent back at once");
    // The winner's buffer waits for settlement.
    assert_eq!(code(w.close_buffer(&req, &p.pubkey(), None)), err::WRONG_STATE);
}

// ---------------------------------------------------------------------------------------------
// The bond, and P1-P4 under the check.

/// The bond is taken at `Commit` of a checked pool request, not before and not without its
/// accounts, and returned on every outcome but FAULTED (here: FULFILLED, NO_ANSWER, and expiry
/// with no release). A self-proving request and an unchecked one post none.
#[test]
fn the_bond_is_posted_at_commit_and_returned_unless_faulted() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let start = w.balance(&w.token(&pk));
    let req = w.create(&Terms { check: CHECKED, ..w.terms(30) }).unwrap();
    assert_eq!(w.balance(&w.token(&pk)), start, "creation takes no bond");
    let s = w.honest(&req, &pk, &a, 30, true);
    let e = w.endorse(0, &req, &s);
    w.upload(&p, &req, &e, &s.records).unwrap();
    let f = w.commit(&p, &req, &a, &s, false).unwrap_err();
    // The program's `NotEnoughAccountKeys`, as the runtime reports it.
    #[allow(deprecated)]
    let missing = InstructionError::NotEnoughAccountKeys;
    assert_eq!(f.instruction(), Some(&missing), "a bonded request needs the bond's accounts");
    assert_eq!(w.state(&req), rq::OPEN);
    w.commit(&p, &req, &a, &s, true).unwrap();
    assert_eq!(start - w.balance(&w.token(&pk)), BOND);
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    w.open(&req);
    assert_eq!(w.state(&req), rq::FULFILLED);
    let paid = w.settle_books(&req, &a, &pk);
    assert_eq!(paid, [PROVER_FEE + BOND, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT]);

    // Truncated without `close_notify` required: NO_ANSWER, the bond back.
    let req = w.create(&Terms { check: CHECKED, ..w.terms(31) }).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 31, |s| {
        let mut r = records(s, &http(&body_of(600)), 200, false);
        r.pop();
        r
    });
    w.serve(0, &p, &req, &s, true).unwrap();
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    w.open(&req);
    assert_eq!(w.state(&req), rq::NO_ANSWER);
    assert_eq!(w.settle_books(&req, &a, &pk), [BOND, PROVER_FEE + BUILDER_ON_PROVER, SEAT_FEE, BUILDER_ON_SEAT]);

    // Committed and never released, past the deadline: the bond back with every fee to the
    // requester.
    let req = w.create(&Terms { check: CHECKED, ..w.terms(32) }).unwrap();
    let s = w.honest(&req, &pk, &a, 32, true);
    w.serve(0, &p, &req, &s, true).unwrap();
    w.past_release_end_and_deadline(&req);
    assert_eq!(w.settle_books(&req, &a, &pk), [BOND, ESCROWED, 0, 0]);

    // Unchecked, and self-proving: no bond, and a `Commit` needs no token accounts.
    let start = w.balance(&w.token(&pk));
    let req = w.create(&w.terms(33)).unwrap();
    let s = w.honest(&req, &pk, &a, 33, true);
    w.serve(0, &p, &req, &s, false).unwrap();
    assert_eq!(w.balance(&w.token(&pk)), start);
    let me = w.requester.insecure_clone();
    let req = w.create(&Terms { mode: rq::MODE_SELF, check: CHECKED, ..w.terms(34) }).unwrap();
    let s = w.honest(&req, &me.pubkey(), &a, 34, true);
    let before = w.balance(&w.token(&me.pubkey()));
    w.serve(0, &me, &req, &s, false).unwrap();
    assert_eq!(w.balance(&w.token(&me.pubkey())), before);
}

/// P1-P4 under the check: a committed record the prover's commit rule refuses is FAULTED (the
/// bond, posted at `Commit`, to the requester, the seat paid); a truncation is FAULTED under
/// `tags+close` and NO_ANSWER under `tags`, the bond back.
#[test]
fn p1_to_p4_under_the_check_fault_the_submitter_and_its_bond() {
    use pqtlsn_wire::check::{BAD_TAG, NO_CLOSE};
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let response = http(&body_of(600));
    type Records = fn(&[u8; 32], &[u8]) -> Vec<Vec<u8>>;
    let cases: [(&str, u8, Records, u8, u32); 6] = [
        (
            "P1: a corrupted record",
            CHECKED,
            |s, resp| {
                let mut r = records(s, resp, 200, true);
                r[1][10] ^= 1;
                r
            },
            rq::FAULTED,
            1 << 8 | BAD_TAG,
        ),
        (
            "P4: a record sealed under another secret",
            CHECKED_CLOSE,
            |s, resp| {
                let mut r = records(s, resp, 200, true);
                r[2] = seal(&[0xee; 32], 2, &resp[400..600], 23);
                r
            },
            rq::FAULTED,
            2 << 8 | BAD_TAG,
        ),
        (
            "P2: a prefix cut inside the message, tags+close",
            CHECKED_CLOSE,
            |s, resp| {
                let mut r = records(s, resp, 200, false);
                r.truncate(2);
                r
            },
            rq::FAULTED,
            1 << 8 | NO_CLOSE,
        ),
        (
            "P2: a prefix cut inside the message, tags",
            CHECKED,
            |s, resp| {
                let mut r = records(s, resp, 200, false);
                r.truncate(2);
                r
            },
            rq::NO_ANSWER,
            0x100 | 7,
        ),
        (
            "P3: the whole message without close_notify, tags+close",
            CHECKED_CLOSE,
            |s, resp| records(s, resp, 200, false),
            rq::FAULTED,
            3 << 8 | NO_CLOSE,
        ),
        ("honest, through close_notify", CHECKED_CLOSE, |s, resp| records(s, resp, 200, true), rq::FULFILLED, 0),
    ];
    for (i, (what, check, recs, state, want_code)) in cases.into_iter().enumerate() {
        let req = w.create(&Terms { check, ..w.terms(40 + i as u64) }).unwrap();
        let resp = response.clone();
        let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 40 + i as u8, move |s| recs(s, &resp));
        w.serve(0, &p, &req, &s, true).unwrap();
        w.release(&req, &a, &s.masked(), &s.token).unwrap();
        w.open(&req);
        let d = w.data(&req);
        assert_eq!((d[rq::STATE], result_code(&d)), (state, want_code), "{what}");
        let paid = w.settle_books(&req, &a, &pk);
        let want = match state {
            rq::FULFILLED => [PROVER_FEE + BOND, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT],
            rq::FAULTED => [0, PROVER_FEE + BUILDER_ON_PROVER + BOND, SEAT_FEE, BUILDER_ON_SEAT],
            _ => [BOND, PROVER_FEE + BUILDER_ON_PROVER, SEAT_FEE, BUILDER_ON_SEAT],
        };
        assert_eq!(paid, want, "{what}");
    }
}

// ---------------------------------------------------------------------------------------------
// S1, S2: the seat after its endorsement.

/// S1: committed, no release by the release end, and the deadline come (before it the request
/// reopens instead). Under the authenticated engine the missing release is the serving seat's:
/// EXPIRED_UNRELEASED_BY_SEAT and the `pqtlsn/unreleased` event naming the request and that seat
/// (the second of two listed). Under the asymmetric engine (a self-proving request, the only kind that allows
/// it) nobody is named: EXPIRED_UNRELEASED, no event. Both return every fee to the requester.
#[test]
fn s1_a_missing_release_after_the_endorsement_is_the_seats_only_under_the_authenticated_engine() {
    let mut w = World::new(2);
    let (a, b) = (w.seat(0), w.seat(1));
    let p = w.provers[0].insecure_clone();
    let me = w.requester.insecure_clone();
    let pk = p.pubkey();
    for (nonce, engine, want, logged) in
        [(50, ENGINE_AUTHENTICATED, rq::EXPIRED_UNRELEASED_BY_SEAT, true), (51, ENGINE_ASYMMETRIC, rq::EXPIRED_UNRELEASED, false)]
    {
        let (terms, committer, escrowed) = if engine == ENGINE_AUTHENTICATED {
            (Terms { seats: vec![a, b], ..w.terms(nonce) }, &p, ESCROWED)
        } else {
            (Terms { mode: rq::MODE_SELF, seats: vec![a, b], engines: rq::ENGINES_ANY, ..w.terms(nonce) }, &me, SEAT_FEE + BUILDER_ON_SEAT)
        };
        let req = w.create(&terms).unwrap();
        let s = w.session(&req, &committer.pubkey(), &b, engine, nonce as u8, |s| records(s, &http("{\"data\":{\"price\":1}}"), 1 << 14, true));
        w.serve(1, committer, &req, &s, false).unwrap();
        assert_eq!(code(w.settle(&req, &b, &pk)), 13, "TOO_EARLY within the release window");
        w.past_release_end(&req);
        assert_eq!(code(w.release(&req, &b, &s.masked(), &s.token)), 2, "a release after its window");
        assert_eq!(code(w.settle(&req, &b, &pk)), err::TOO_EARLY, "before the deadline it reopens instead");
        w.past_release_end_and_deadline(&req);
        let paid = w.settle_books(&req, &b, &pk);
        let d = w.data(&req);
        assert_eq!((d[rq::STATE], result_code(&d)), (rq::EXPIRED, want));
        assert_eq!(paid, [0, escrowed, 0, 0, 0]);
        let unreleased: Vec<Vec<u8>> = events(&w.logs).into_iter().filter(|e| e.starts_with(UNRELEASED)).collect();
        if logged {
            assert_eq!(unreleased, [[UNRELEASED, req.as_ref(), b.as_ref()].concat()], "the serving seat is logged");
        } else {
            assert!(unreleased.is_empty(), "nobody is logged under the asymmetric engine");
        }
    }
}

/// S2: a release with a token that does not open the lock (LOCK), or a masked secret that does
/// not open the statement's secret (SATS), lands nothing; the seat's own release then lands.
#[test]
fn s2_a_release_that_does_not_open_lands_nothing() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let req = w.create(&w.terms(60)).unwrap();
    let s = w.honest(&req, &p.pubkey(), &a, 60, true);
    w.serve(0, &p, &req, &s, false).unwrap();
    let mut wrong_token = s.token;
    wrong_token[0] ^= 1;
    assert_eq!(code(w.release(&req, &a, &s.masked(), &wrong_token)), err::LOCK);
    let mut garbage = s.masked();
    garbage[31] ^= 1;
    assert_eq!(code(w.release(&req, &a, &garbage, &s.token)), err::SATS);
    // `masked` alone is not enough: a prover that learned the secret has no token.
    assert_eq!(code(w.release(&req, &a, &s.masked(), &[0; 32])), err::LOCK);
    assert_eq!(w.state(&req), rq::COMMITTED);
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    assert_eq!(code(w.release(&req, &a, &s.masked(), &s.token)), err::WRONG_STATE, "once");
}

// ---------------------------------------------------------------------------------------------
// Any-of seats.

/// A request listing seats [A, B] with A idle is committed with B's endorsement, released by B,
/// answered as B's, and B's owner is paid. A seat the request does not list is refused; so is A's
/// endorsement presented with B's account, a statement naming A committed with B, and a release by
/// the listed seat that did not serve.
#[test]
fn any_of_seats_the_serving_seat_is_bound_three_ways() {
    let mut w = World::new(3);
    let (a, b, c) = (w.seat(0), w.seat(1), w.seat(2));
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&Terms { seats: vec![a, b], ..w.terms(70) }).unwrap();
    assert_eq!(rq::seats(&w.data(&req)), Some(&[a.to_bytes(), b.to_bytes()][..]));
    assert_eq!(w.data(&req)[rq::SEAT..rq::SEAT + 32], [0; 32], "no serving seat before the commitment");

    // A seat that is not listed: its own endorsement of a statement naming it.
    let sc = w.honest(&req, &pk, &c, 70, true);
    let ec = w.endorse(2, &req, &sc);
    w.upload(&p, &req, &ec, &sc.records).unwrap();
    assert_eq!(code(w.commit(&p, &req, &c, &sc, false)), err::SEATS);
    // A statement naming A, endorsed by A, presented with B's account.
    let sa = w.honest(&req, &pk, &a, 71, true);
    let ea = w.endorse(0, &req, &sa);
    w.write(&p, &req, 0, &ea).unwrap();
    assert_eq!(code(w.commit(&p, &req, &b, &sa, false)), err::STATEMENT, "the context names A");
    // A statement naming B, endorsed by A's key (as if for B), presented with B's account.
    let sb = w.honest(&req, &pk, &b, 72, true);
    let (forged, _) = w.sign(0, &w.endorsement(&req, &b, &sb));
    w.rewrite(&p, &req, &forged, &sb.records);
    assert_eq!(code(w.commit(&p, &req, &b, &sb, false)), err::SIGNATURE, "A's key does not sign for B");
    // B serves.
    let eb = w.endorse(1, &req, &sb);
    w.write(&p, &req, 0, &eb).unwrap();
    w.commit(&p, &req, &b, &sb, false).unwrap();
    assert_eq!(w.data(&req)[rq::SEAT..rq::SEAT + 32], b.to_bytes());
    // A cannot release B's commitment, not even with B's token.
    let f = w.release(&req, &a, &sb.masked(), &sb.token).unwrap_err();
    assert_eq!(f.instruction(), Some(&InstructionError::InvalidAccountData));
    w.release(&req, &b, &sb.masked(), &sb.token).unwrap();
    w.open(&req);
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::FULFILLED);
    assert_eq!(account::answer(&d).unwrap().seat, b.to_bytes(), "the answer is B's");
    // Settled to B's owner, A's owner nothing; naming A at settlement is refused.
    let f = w.settle(&req, &a, &pk).unwrap_err();
    assert_eq!(f.instruction(), Some(&InstructionError::InvalidAccountData));
    let paid = w.settle_books(&req, &b, &pk);
    assert_eq!(paid, [PROVER_FEE, 0, 0, SEAT_FEE, 0, BUILDER_ON_PROVER + BUILDER_ON_SEAT]);
}

/// `CreateRequest` lists 1 to 4 live seats, no two the same.
#[test]
fn a_request_lists_one_to_four_distinct_live_seats() {
    let mut w = World::new(3);
    let s: Vec<Address> = (0..3).map(|i| w.seat(i)).collect();
    let fourth = w.add_seat(3);
    assert_eq!(code(w.create(&Terms { seats: vec![], ..w.terms(80) })), err::SEATS, "none");
    assert_eq!(code(w.create(&Terms { seats: vec![s[0], s[1], s[0]], ..w.terms(80) })), err::SEATS, "a seat twice");
    let five = vec![s[0], s[1], s[2], fourth, Address::new_unique()];
    assert_eq!(code(w.create(&Terms { seats: five, ..w.terms(80) })), err::SEATS, "five");
    let f = w.create(&Terms { seats: vec![s[0], Address::new_unique()], ..w.terms(80) }).unwrap_err();
    assert_eq!(f.instruction(), Some(&InstructionError::InvalidAccountData), "an account that is not a seat");
    let req = w.create(&Terms { seats: vec![s[0], s[1], s[2], fourth], ..w.terms(80) }).unwrap();
    assert_eq!(rq::seats(&w.data(&req)).map(<[_]>::len), Some(4));
}

/// Review F7: `CreateRequest` takes only live seats. A seat whose key has expired (its last live
/// slot passed) and an attested seat whose registration has lapsed are refused (`SEAT_EXPIRED`,
/// `ATTESTATION_LAPSED`), alone or beside a live one, and nothing is created or escrowed: such a
/// request could never be committed and would hold its escrow to its deadline. The controls: the
/// same seat at its key's last live slot, and the attested seat once its registration counts again.
#[test]
fn a_request_listing_an_expired_or_lapsed_seat_is_refused() {
    let mut w = World::new(1);
    let live = w.seat(0);
    let expiry = w.now().0 + 10;
    let short = w.add_seat_expiring(1, expiry);
    let attested = w.add_seat(2);
    attest_in_place(&mut w, &attested, &[0x5c; wa::appraisal::LEN]);
    let until = |w: &mut World, t: u32| {
        let mut a = w.svm.get_account(&attested).unwrap();
        a.data[st::ATTESTED_UNTIL..st::ATTESTED_UNTIL + 4].copy_from_slice(&t.to_le_bytes());
        w.svm.set_account(attested, a).unwrap();
    };
    w.warp(expiry);
    w.create(&Terms { seats: vec![short], ..w.terms(90) }).expect("the key's last live slot");
    w.warp(expiry + 1);
    assert_eq!(code(w.create(&Terms { seats: vec![short], ..w.terms(91) })), err::SEAT_EXPIRED);
    assert_eq!(code(w.create(&Terms { seats: vec![live, short], ..w.terms(91) })), err::SEAT_EXPIRED, "beside a live seat");
    let now = w.now().1 as u32;
    until(&mut w, now - 1);
    assert_eq!(code(w.create(&Terms { seats: vec![attested], ..w.terms(92) })), err::ATTESTATION_LAPSED);
    assert_eq!(code(w.create(&Terms { seats: vec![attested, live], ..w.terms(92) })), err::ATTESTATION_LAPSED, "beside a live seat");
    for n in [91, 92] {
        let req = request_address(&w.requester.pubkey(), n);
        assert!(w.data(&req).is_empty() && w.data(&escrow_address(&req)).is_empty(), "nothing created for {n}");
    }
    until(&mut w, now);
    w.create(&Terms { seats: vec![attested, live], ..w.terms(92) }).expect("a registration that counts this second");
}

/// sol-pqtlsn asks no HEAD request: its response has no body, and every query reads one. A pool
/// request whose template buffer holds one is refused at `CreateRequest`; the same request as a GET
/// is created.
#[test]
fn a_head_request_is_refused_at_create() {
    const HEAD: &[u8] = b"HEAD /v1/price?symbol=DREGG HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";
    let mut w = World::new(1);
    assert_eq!(code(w.create(&Terms { texts: vec![HEAD], ..w.terms(85) })), err::TEMPLATE);
    w.create(&w.terms(86)).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Who commits.

/// A prover a pool request lists alone commits it; only the requester commits a self-proving one,
/// whose terms carry no prover fee and list no prover.
#[test]
fn only_a_listed_prover_or_the_requester_commits() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let (p, named) = (w.provers[0].insecure_clone(), w.provers[1].insecure_clone());
    let req = w.create(&Terms { provers: vec![named.pubkey().to_bytes()], ..w.terms(90) }).unwrap();
    let s = w.honest(&req, &p.pubkey(), &a, 90, true);
    assert_eq!(code(w.serve(0, &p, &req, &s, false)), err::NOT_NAMED);
    let t = w.honest(&req, &named.pubkey(), &a, 91, true);
    w.serve(0, &named, &req, &t, false).unwrap();

    let me = w.requester.insecure_clone();
    let req = w.create(&Terms { mode: rq::MODE_SELF, ..w.terms(92) }).unwrap();
    assert_eq!(w.state(&req), rq::OPEN);
    let s = w.honest(&req, &p.pubkey(), &a, 92, true);
    assert_eq!(code(w.serve(0, &p, &req, &s, false)), err::NOT_NAMED);
    let t = w.honest(&req, &me.pubkey(), &a, 93, true);
    w.serve(0, &me, &req, &t, false).unwrap();
    assert_eq!(code(w.create(&Terms { mode: rq::MODE_SELF, provers: vec![[5; 32]], ..w.terms(94) })), err::MODE);
}

/// A pool request listing provers: the first commits at any slot before the deadline; a later one
/// is refused (NOT_NAMED) from the creation through the window's last slot and taken from
/// `OPENED_SLOT + PROVER_WINDOW_SLOTS` on; a key it does not list is refused at every slot. A
/// `Reopen` opens the request at its own slot, and the window runs again from there. A list with
/// a zero key, a key twice or five keys is refused at creation.
#[test]
fn the_first_listed_prover_has_a_window_and_the_others_commit_after_it() {
    let mut w = World::new(2);
    let (a, b) = (w.seat(0), w.seat(1));
    let (first, second, stranger) = (w.provers[0].insecure_clone(), w.provers[1].insecure_clone(), w.provers[2].insecure_clone());
    let listed = vec![first.pubkey().to_bytes(), second.pubkey().to_bytes()];
    for bad in [vec![listed[0], [0; 32]], vec![listed[0], listed[1], listed[0]], (1..=5).map(|i| [i; 32]).collect()] {
        assert_eq!(code(w.create(&Terms { provers: bad, ..w.terms(240) })), err::NOT_NAMED);
    }
    let req = w.create(&Terms { provers: listed.clone(), seats: vec![a, b], deadline_in: 6_000, ..w.terms(241) }).unwrap();
    let opened = w.slot_at(&req, rq::OPENED_SLOT);
    assert_eq!((opened, w.data(&req)[rq::N_PROVERS]), (w.slot_at(&req, rq::CREATED_SLOT), 2), "opened at its creation");
    let edge = opened + rq::PROVER_WINDOW_SLOTS;
    // Inside the window: the later prover and a stranger are refused.
    let s = w.honest(&req, &stranger.pubkey(), &a, 241, true);
    assert_eq!(code(w.serve(0, &stranger, &req, &s, false)), err::NOT_NAMED);
    let s2 = w.honest(&req, &second.pubkey(), &a, 242, true);
    assert_eq!(code(w.serve(0, &second, &req, &s2, false)), err::NOT_NAMED, "the second listed, at the creation");
    w.warp(edge - 1);
    let e = w.endorse(0, &req, &s2);
    w.rewrite(&second, &req, &e, &s2.records);
    assert_eq!(code(w.commit(&second, &req, &a, &s2, false)), err::NOT_NAMED, "the window's last slot is the first prover's");
    // From the window's end: the later prover commits; the stranger never.
    w.warp(edge);
    let e = w.endorse(0, &req, &s);
    w.rewrite(&stranger, &req, &e, &s.records);
    assert_eq!(code(w.commit(&stranger, &req, &a, &s, false)), err::NOT_NAMED, "unlisted, after the window too");
    let e = w.endorse(0, &req, &s2);
    w.rewrite(&second, &req, &e, &s2.records);
    w.commit(&second, &req, &a, &s2, false).unwrap();
    assert_eq!(w.data(&req)[rq::SUBMITTER..rq::SUBMITTER + 32], listed[1]);
    // A does not release: reopened, the window runs again from the Reopen's slot.
    let end = rq::release_end(w.slot_at(&req, rq::COMMIT_BY));
    w.warp(end + 1);
    w.reopen(&req, &second.pubkey()).unwrap();
    let reopened = w.slot_at(&req, rq::OPENED_SLOT);
    assert_eq!(reopened, end + 1, "opened at the Reopen's slot");
    w.close_buffer(&req, &second.pubkey(), Some(&second)).unwrap();
    let s3 = w.honest(&req, &second.pubkey(), &b, 243, true);
    assert_eq!(code(w.serve(1, &second, &req, &s3, false)), err::NOT_NAMED, "the later prover waits for the new window");
    // The first commits at any slot: here past its first window's end, inside the new one.
    let f = w.honest(&req, &first.pubkey(), &b, 244, true);
    w.serve(1, &first, &req, &f, false).unwrap();
    assert_eq!(w.data(&req)[rq::SUBMITTER..rq::SUBMITTER + 32], listed[0]);

    // The first listed, long after its window, on a request nobody committed.
    let req = w.create(&Terms { provers: listed.clone(), deadline_in: 6_000, ..w.terms(245) }).unwrap();
    w.warp(w.slot_at(&req, rq::OPENED_SLOT) + rq::PROVER_WINDOW_SLOTS + 1_000);
    let f = w.honest(&req, &first.pubkey(), &a, 245, true);
    w.serve(0, &first, &req, &f, false).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Leaves.

/// An endorsement's leaf is taken by its `Commit`: the same leaf endorsing another request's
/// session is LEAF_USED there, and a rotation signed with it is refused too; a rotation with an
/// untaken leaf lands.
#[test]
fn a_leaf_a_commit_took_never_signs_again() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let r1 = w.create(&w.terms(100)).unwrap();
    let r2 = w.create(&w.terms(101)).unwrap();
    let s1 = w.honest(&r1, &p.pubkey(), &a, 100, true);
    let s2 = w.honest(&r2, &p.pubkey(), &a, 101, true);
    let leaf = w.leaf;
    w.serve(0, &p, &r1, &s1, false).unwrap();
    w.leaf = leaf;
    assert_eq!(code(w.serve(0, &p, &r2, &s2, false)), err::LEAF_USED);
    // A rotation to key 2, signed by the seat's key with the taken leaf, then with a fresh one.
    let new_pk = key(2).public_key();
    let rotate = |w: &mut World, leaf: u32| {
        let rot = ix::Rotation {
            program_id: PROGRAM.to_bytes(),
            seat: a.to_bytes(),
            epoch: 0,
            new_pk_seed: new_pk[..20].try_into().unwrap(),
            new_pk_root: new_pk[20..].try_into().unwrap(),
            new_expiry: SEAT_EXPIRY,
        };
        let sig = key(0).sign(leaf, &rot.digest(&Keccak256), &[0xaa; 20]).unwrap();
        let record = pda(&[account::KEY_SEED, &new_pk[..20], &new_pk[20..]]);
        let data = [&[ix::ROTATE_SEAT_ROOT][..], &new_pk, &SEAT_EXPIRY.to_le_bytes(), &sig].concat();
        let accounts = vec![AccountMeta::new(w.payer.pubkey(), true), wm(a), wm(record), rm(SYSTEM)];
        w.send(&[Instruction { program_id: PROGRAM, accounts, data }], &[])
    };
    assert_eq!(code(rotate(&mut w, leaf)), err::LEAF_USED);
    rotate(&mut w, 700).unwrap();
    assert_eq!(w.data(&a)[st::PK_SEED..st::PK_SEED + 40], new_pk);
}

/// A seat of a seat process's height (16: 65,536 leaves, `jorts::SEAT_HEIGHT`): its account is
/// the fields and an 8,192-byte bitmap, rent the owner pays; its endorsements verify at its height
/// on the first, a middle and the last endorsing leaf; a leaf a `Commit` took is refused again; a
/// signature cut to another height's length is refused; the last leaf, which no endorsement takes,
/// signs its rotation (988 bytes of signature, a v1 transaction's worth), after which the bitmap is
/// clear for the new key. Prints the rent and `CreateSeat`'s compute units at both heights.
#[test]
fn a_seat_of_height_16_endorses_on_every_leaf_and_rotates_with_its_last() {
    use pqtlsn_sol_wire::jorts;
    // Seats 0 to 3 at height 10, so the tall seat is seat [`TALL`] (a seat's index is its key's).
    let mut w = World::new(TALL);
    let owner = Keypair::new();
    let (tall, create_cu) = w.add_seat_by(&owner, TALL, SEAT_EXPIRY).unwrap();
    let short = w.seat(0);
    let (lt, ls) = (w.data(&tall).len(), w.data(&short).len());
    assert_eq!((lt, ls), (st::len(16), st::len(10)));
    assert_eq!((lt, ls), (242 + 8_192, 242 + 128));
    assert_eq!(st::height_of(&w.data(&tall)), Some(16));
    let (rent16, rent10) = (w.svm.minimum_balance_for_rent_exemption(lt), w.svm.minimum_balance_for_rent_exemption(ls));
    assert_eq!(w.svm.get_account(&tall).unwrap().lamports, rent16, "the owner paid the whole account's rent");
    eprintln!("seat account: height 16 {lt} B, rent {rent16} lamports; height 10 {ls} B, rent {rent10}; CreateSeat at 16: {create_cu} CU");
    let p = w.provers[0].insecure_clone();
    let last_endorsing = jorts::leaves(16) as u32 - 2;
    for (n, leaf) in [(0u64, 0u32), (1, 32_768), (2, last_endorsing)] {
        let nonce = 200 + n;
        let req = w.create(&Terms { seats: vec![tall], ..w.terms(nonce) }).unwrap();
        let s = w.honest(&req, &p.pubkey(), &tall, nonce as u8, true);
        w.leaf = leaf;
        let e = w.endorsement(&req, &tall, &s);
        let (bytes, _) = w.sign(TALL, &e);
        assert_eq!(release::endorsement_parts(&bytes).unwrap().signature(16).unwrap().len(), 988);
        let bonded = rq::bond(&w.data(&req)).unwrap() != 0;
        // The signature read as a height-10 one (its first 868 bytes, the rest zeroed): refused.
        let mut cut = bytes.clone();
        cut[40 + jorts::sig_len(10)..].fill(0);
        w.upload(&p, &req, &cut, &s.records).unwrap();
        assert_eq!(code(w.commit(&p, &req, &tall, &s, bonded)), err::SIGNATURE, "leaf {leaf}: cut to height 10");
        w.write(&p, &req, 0, &bytes).unwrap();
        let cu = w.commit(&p, &req, &tall, &s, bonded).unwrap();
        assert!(w.leaf_taken(&tall, leaf), "leaf {leaf}");
        eprintln!("Commit at height 16, leaf {leaf}, {} B of records: {cu} CU", s.records.len());
    }
    // A leaf a commitment took signs no other commitment.
    let req = w.create(&Terms { seats: vec![tall], ..w.terms(210) }).unwrap();
    let s = w.honest(&req, &p.pubkey(), &tall, 210, true);
    w.leaf = 32_768;
    let bonded = rq::bond(&w.data(&req)).unwrap() != 0;
    let e = w.endorse(TALL, &req, &s);
    w.upload(&p, &req, &e, &s.records).unwrap();
    assert_eq!(code(w.commit(&p, &req, &tall, &s, bonded)), err::LEAF_USED);
    assert_eq!(st::leaves_used(&w.data(&tall)), Some(3));
    // The rotation, signed with the last leaf (65,535), which no endorsement took.
    let new_pk = [0x5c; 40];
    let rot = ix::Rotation {
        program_id: PROGRAM.to_bytes(),
        seat: tall.to_bytes(),
        epoch: 0,
        new_pk_seed: new_pk[..20].try_into().unwrap(),
        new_pk_root: new_pk[20..].try_into().unwrap(),
        new_expiry: SEAT_EXPIRY,
    };
    let sig = key(TALL).sign(jorts::leaves(16) as u32 - 1, &rot.digest(&Keccak256), &[0xaa; 20]).unwrap();
    assert_eq!(sig.len(), 988);
    let record = pda(&[account::KEY_SEED, &new_pk[..20], &new_pk[20..]]);
    let data = [&[ix::ROTATE_SEAT_ROOT][..], &new_pk, &SEAT_EXPIRY.to_le_bytes(), &sig].concat();
    let accounts = vec![AccountMeta::new(w.payer.pubkey(), true), wm(tall), wm(record), rm(SYSTEM)];
    let rotate_cu = w.send(&[Instruction { program_id: PROGRAM, accounts, data }], &[]).unwrap();
    eprintln!("RotateSeatRoot at height 16 (last leaf): {rotate_cu} CU");
    let d = w.data(&tall);
    assert_eq!((&d[st::PK_SEED..st::PK_SEED + 40], st::height_of(&d)), (&new_pk[..], Some(16)), "the new key, the seat's height");
    assert_eq!(st::leaves_used(&d), Some(0), "the new key's bitmap starts clear");
    assert_eq!(d.len(), st::len(16));
}

// ---------------------------------------------------------------------------------------------
// The buffer.

/// `Write` needs no request state, only the submitter's own buffer with its head zero: another
/// key cannot write into it, and nobody writes into a buffer a `Commit` took.
#[test]
fn a_buffer_is_written_only_by_its_maker_and_only_before_its_commit() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let (p, q) = (w.provers[0].insecure_clone(), w.provers[1].insecure_clone());
    let req = w.create(&w.terms(110)).unwrap();
    let s = w.honest(&req, &p.pubkey(), &a, 110, true);
    let e = w.endorse(0, &req, &s);
    let buffer = w.upload(&p, &req, &e, &s.records).unwrap();
    // Another key's write names its own buffer address, which holds nothing of the program's.
    let mut data = vec![0u8; 9];
    ix::write(&mut data, 0, b"evil").unwrap();
    let accounts = vec![AccountMeta::new_readonly(q.pubkey(), true), rm(req), wm(buffer)];
    assert_eq!(code(w.send(&[Instruction { program_id: PROGRAM, accounts, data }], &[&q])), err::BUFFER);
    w.commit(&p, &req, &a, &s, false).unwrap();
    assert_eq!(code(w.write(&p, &req, ix::WRITE_RECORDS, b"late")), err::BUFFER, "the buffer is committed");
    assert_eq!(w.data(&buffer)[..32], req.to_bytes());
}

// ---------------------------------------------------------------------------------------------
// Measured.

/// The compute units of the largest `Commit` (a buffer of four full records, `rq::MAX_BUFFER`'s
/// worth, hashed; the endorsement verified; the bond moved) and of a `Release` of a request of one
/// query and of eight, printed; `ix::RELEASE_ROOM` covers the release, and a `Release` with an
/// `Open` of `ix::open_budget_after_release` bytes beside it fits one transaction for one query
/// and for eight.
#[test]
fn commit_and_release_compute_units() {
    // Seats 0 to 3 at height 10, so the tall seat is seat [`TALL`] (a seat's index is its key's).
    let mut w = World::new(TALL);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let full = http(&body_of(4 * (1 << 14) - 200));
    let req = w.create(&Terms { check: CHECKED, ..w.terms(120) }).unwrap();
    let s = w.session(&req, &p.pubkey(), &a, ENGINE_AUTHENTICATED, 120, |s| records(s, &full, 1 << 14, false));
    assert!(s.records.len() <= rq::MAX_BUFFER as usize && s.records.len() > 3 * (1 << 14));
    let commit = w.serve(0, &p, &req, &s, true).unwrap();
    eprintln!("Commit of {} B of records, bonded, a seat of height 10: {commit} CU", s.records.len());
    // The same at a seat process's height: six more tree levels to verify.
    let tall = w.add_seat(TALL);
    let req = w.create(&Terms { check: CHECKED, seats: vec![tall], ..w.terms(119) }).unwrap();
    let s = w.session(&req, &p.pubkey(), &tall, ENGINE_AUTHENTICATED, 119, |s| records(s, &full, 1 << 14, false));
    let commit16 = w.serve(TALL, &p, &req, &s, true).unwrap();
    eprintln!("Commit of {} B of records, bonded, a seat of height 16: {commit16} CU (+{})", s.records.len(), commit16 - commit);
    for (nonce, queries) in [(121, 1), (122, rq::MAX_QUERIES)] {
        let req = w.create(&Terms { queries, ..w.terms(nonce) }).unwrap();
        let s = w.session(&req, &p.pubkey(), &a, ENGINE_AUTHENTICATED, nonce as u8, |s| records(s, &full, 1 << 14, false));
        w.serve(0, &p, &req, &s, false).unwrap();
        let release = w.release(&req, &a, &s.masked(), &s.token).unwrap();
        eprintln!("Release, {queries} queries: {release} CU");
        assert!(release < u64::from(ix::RELEASE_ROOM), "RELEASE_ROOM covers a release");
        // The same release beside the open, in one transaction, opening as many bytes as it may.
        let req = w.create(&Terms { queries, ..w.terms(nonce + 10) }).unwrap();
        let s = w.session(&req, &p.pubkey(), &a, ENGINE_AUTHENTICATED, nonce as u8 + 10, |s| records(s, &full, 1 << 14, false));
        w.serve(0, &p, &req, &s, false).unwrap();
        let budget = ix::open_budget_after_release(rq::SUITE_CHACHA20_POLY1305, queries);
        let both = [w.release_ix(&req, &a, &s.masked(), &s.token), w.open_ix(&req, budget)];
        let cu = w.send(&both, &[]).unwrap();
        eprintln!("Release + Open of {budget} B, {queries} queries: {cu} CU");
        assert_eq!(w.state(&req), rq::RELEASED, "opened part of the way");
    }
}

/// The `Open` that concludes a request logs its `pqtlsn/request` event (kind concluded), and its
/// `Settle` logs another (kind settled): each the body `account::event::request_event` makes of the
/// account as the instruction left it, so an explorer that starts after `CloseRequest` finds the
/// outcome, the serving seat, the submitter and the first value in the logs alone. An expiry with
/// nothing committed logs no seat and no submitter. Prints what the two instructions cost.
#[test]
fn a_conclusion_and_a_settlement_each_log_the_requests_outcome() {
    use account::event;
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&w.terms(140)).unwrap();
    let s = w.honest(&req, &pk, &a, 140, true);
    let e = w.endorse(0, &req, &s);
    w.upload(&p, &req, &e, &s.records).unwrap();
    let bonded = rq::bond(&w.data(&req)).unwrap() != 0;
    w.commit(&p, &req, &a, &s, bonded).unwrap();
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    let ours =
        |w: &World| -> Vec<Vec<u8>> { events(&w.logs).into_iter().filter_map(|e| e.strip_prefix(event::REQUEST_TAG).map(<[u8]>::to_vec)).collect() };
    let mut open_cu = 0;
    while w.state(&req) == rq::RELEASED {
        let ixn = w.open_ix(&req, ix::open_budget(rq::SUITE_CHACHA20_POLY1305, 1));
        open_cu = w.send(&[ixn], &[]).unwrap();
        if w.state(&req) == rq::RELEASED {
            assert!(ours(&w).is_empty(), "an Open that does not conclude logs nothing");
        }
    }
    eprintln!("the concluding Open: {open_cu} CU");
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::FULFILLED);
    let slot = u64::from_le_bytes(d[rq::RESULT_SLOT..rq::RESULT_SLOT + 8].try_into().unwrap());
    let (body, len) = event::request_event(&d, event::CONCLUDED, req.as_array(), slot).unwrap();
    assert_eq!(ours(&w), vec![body[..len].to_vec()], "the concluding Open's event");
    let ev = &body[..len];
    assert_eq!((ev[event::request::STATE], &ev[event::request::SEAT..event::request::SEAT + 32]), (rq::FULFILLED, a.as_ref()));
    assert_eq!(&ev[event::request::SUBMITTER..event::request::SUBMITTER + 32], pk.as_ref());
    assert!(len > event::request::VALUE, "it carries the first value");
    // The commitment recorded the serving seat's link key, which the event carries too: what a
    // verifier pins a receipt to after the seat, or the request, has closed.
    let link = &w.data(&a)[st::LINK_KEY..st::LINK_KEY + 32];
    assert_eq!((&d[rq::SEAT_LINK_KEY..rq::SEAT_LINK_KEY + 32], &ev[event::request::SEAT_LINK_KEY..event::request::SEAT_LINK_KEY + 32]), (link, link));
    assert_eq!(&ev[event::request::STATEMENT_DIGEST..event::request::STATEMENT_DIGEST + 32], &d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32]);
    let settle_cu = w.settle(&req, &a, &pk).unwrap();
    eprintln!("its Settle: {settle_cu} CU");
    let d = w.data(&req);
    let settled = u64::from_le_bytes(d[rq::SETTLE_SLOT..rq::SETTLE_SLOT + 8].try_into().unwrap());
    let (body, len) = event::request_event(&d, event::SETTLED, req.as_array(), settled).unwrap();
    assert_eq!(ours(&w), vec![body[..len].to_vec()], "the Settle's event");
    eprintln!("the events' bodies: {len} B (a value of {} B)", len - event::request::VALUE);

    // Nothing committed: expired, no seat, no submitter.
    let req = w.create(&w.terms(141)).unwrap();
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.warp(deadline + 1);
    w.settle(&req, &Address::new_unique(), &pk).unwrap();
    let [ev] = &ours(&w)[..] else { panic!("one event: {:?}", w.logs) };
    assert_eq!((ev[event::request::KIND], ev[event::request::STATE]), (event::SETTLED, rq::EXPIRED));
    assert_eq!(u32::from_le_bytes(ev[event::request::CODE..event::request::CODE + 4].try_into().unwrap()), rq::EXPIRED_UNCOMMITTED);
    assert_eq!(&ev[event::request::SEAT..event::request::SLOT], &[0u8; 64][..], "no seat, no submitter");
}

/// An open request past its deadline expires uncommitted: it has no serving seat, so `Settle` reads
/// none (any account in its place), and the requester gets everything back. Before the deadline
/// passes it cannot settle, and at the deadline nothing commits.
#[test]
fn an_uncommitted_request_expires_without_a_seat() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&Terms { check: CHECKED, ..w.terms(130) }).unwrap();
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    let s = w.honest(&req, &pk, &a, 130, true);
    let e = w.endorse(0, &req, &s);
    w.upload(&p, &req, &e, &s.records).unwrap();
    w.warp(deadline);
    assert_eq!(code(w.commit(&p, &req, &a, &s, true)), 2, "DEADLINE: nothing commits at the deadline slot");
    assert_eq!(code(w.settle(&req, &a, &pk)), 13, "TOO_EARLY at the deadline slot");
    w.warp(deadline + 1);
    let nobody = Address::new_unique();
    let before = w.books(&req, &pk);
    w.settle(&req, &nobody, &pk).unwrap();
    let after = w.books(&req, &pk);
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], result_code(&d)), (rq::EXPIRED, rq::EXPIRED_UNCOMMITTED));
    assert_eq!(after[1] - before[1], ESCROWED, "the requester gets everything back");
    assert_eq!((after[0], after[2], after[3], after[4]), (before[0], before[2], before[3], 0), "nobody else is paid; the escrow is empty");
    // The upload nobody committed is its maker's, closed by anyone now that the request is not open.
    w.close_buffer(&req, &pk, None).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Round 2: one clock, the instance, the records, the window, the key's life.

/// Fix 1 (lifecycle C4, GLM F1): `Commit` lands only strictly before the commit-by slot the seat's
/// endorsement signed, which is at most the deadline. One slot late it is LATE: the request stays
/// open, the leaf untaken, the bond unmoved, so no commitment exists that the seat has stopped
/// waiting for. A commit-by slot past the deadline is LATE as well. In the last slot before the
/// commit-by slot the commitment lands, and records that slot.
#[test]
fn a_commit_at_or_after_the_seats_commit_by_slot_is_refused() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&Terms { check: CHECKED, ..w.terms(140) }).unwrap();
    let s = w.honest(&req, &pk, &a, 140, true);
    let e = w.endorsement(&req, &a, &s);
    let (bytes, leaf) = w.sign(0, &e);
    w.upload(&p, &req, &bytes, &s.records).unwrap();
    let tokens = w.balance(&w.token(&pk));
    w.warp(e.commit_by);
    assert_eq!(code(w.commit(&p, &req, &a, &s, true)), err::LATE, "at the commit-by slot");
    assert_eq!(w.state(&req), rq::OPEN);
    assert!(!w.leaf_taken(&a, leaf), "the late endorsement's leaf is untaken");
    assert_eq!(w.balance(&w.token(&pk)), tokens, "no bond moved");
    assert_eq!(w.data(&buffer_address(&pk, &req))[..32], [0; 32], "the buffer is not taken");
    // A commit-by slot past the deadline: the seat never signs one, and the program never takes it.
    let deadline = w.slot_at(&req, rq::DEADLINE_SLOT);
    let past = Endorsement { commit_by: deadline + 1, ..w.endorsement(&req, &a, &s) };
    let (bytes, _) = w.sign(0, &past);
    w.write(&p, &req, 0, &bytes).unwrap();
    assert_eq!(code(w.commit(&p, &req, &a, &s, true)), err::LATE, "a commit-by slot past the deadline");
    // A fresh endorsement, committed in the last slot before its commit-by slot.
    let e = w.endorsement(&req, &a, &s);
    let (bytes, leaf) = w.sign(0, &e);
    w.write(&p, &req, 0, &bytes).unwrap();
    w.warp(e.commit_by - 1);
    w.commit(&p, &req, &a, &s, true).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    assert!(w.leaf_taken(&a, leaf));
    assert_eq!((w.slot_at(&req, rq::COMMIT_BY), w.slot_at(&req, rq::COMMIT_SLOT)), (e.commit_by, e.commit_by - 1));
}

/// Fix 2 (GLM F2): an endorsement names the instance of its request (its `CREATED_SLOT`). Two
/// provers' sessions of one request are endorsed; the first commits, is released and concluded,
/// and the requester settles and closes the request and makes it again at the same address before
/// the second endorsement's commit-by slot. The second prover's buffer, never taken, still holds
/// that endorsement: its `Commit` on the new request is refused (SIGNATURE) and moves nothing. The
/// control: the same session endorsed for the new instance (the lock and commit-by slot unchanged)
/// commits.
#[test]
fn an_endorsement_of_a_closed_request_does_not_commit_its_successor_at_the_address() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let (p, q) = (w.provers[0].insecure_clone(), w.provers[1].insecure_clone());
    let req = w.create(&w.terms(150)).unwrap();
    let first = w.slot_at(&req, rq::CREATED_SLOT);
    let s = w.honest(&req, &p.pubkey(), &a, 150, true);
    let t = w.honest(&req, &q.pubkey(), &a, 151, true);
    let et = w.endorsement(&req, &a, &t);
    let (t_bytes, t_leaf) = w.sign(0, &et);
    w.upload(&q, &req, &t_bytes, &t.records).unwrap();
    w.serve(0, &p, &req, &s, false).unwrap();
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    w.open(&req);
    assert_eq!(w.state(&req), rq::FULFILLED);
    w.settle(&req, &a, &p.pubkey()).unwrap();
    w.close_buffer(&req, &p.pubkey(), None).unwrap();
    w.close_request(&req).unwrap();
    assert!(w.data(&req).is_empty(), "closed");
    w.warp(first + 10);
    assert!(first + 10 < et.commit_by, "the old endorsement's commit-by slot is still ahead");
    assert_eq!(w.create(&w.terms(150)).unwrap(), req, "the same address");
    assert_eq!(w.slot_at(&req, rq::CREATED_SLOT), first + 10, "another instance");
    assert_eq!(code(w.commit(&q, &req, &a, &t, false)), err::SIGNATURE, "the old instance's endorsement");
    assert_eq!(w.state(&req), rq::OPEN);
    assert!(!w.leaf_taken(&a, t_leaf));
    let (bytes, _) = w.sign(0, &Endorsement { instance: first + 10, ..et });
    w.write(&q, &req, 0, &bytes).unwrap();
    w.commit(&q, &req, &a, &t, false).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
}

/// Fix 3 (GLM construction D): the endorsement names `R` of the records the seat was shown. A
/// `Commit` of other records under it is refused at the signature (the program takes `R` from the
/// buffer's records, not from the instruction): nothing moves, the leaf is
/// untaken. The endorsed records then commit.
#[test]
fn a_commit_of_other_records_than_the_endorsed_ones_is_refused() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&Terms { check: CHECKED, ..w.terms(160) }).unwrap();
    let s = w.honest(&req, &pk, &a, 160, true);
    let e = w.endorsement(&req, &a, &s);
    let (bytes, leaf) = w.sign(0, &e);
    // The same statement and secret, the last record's last byte flipped.
    let mut other = s.records.clone();
    *other.last_mut().unwrap() ^= 1;
    let forged = Session { records: other.clone(), ..s.clone() };
    w.upload(&p, &req, &bytes, &other).unwrap();
    let tokens = w.balance(&w.token(&pk));
    assert_eq!(code(w.commit(&p, &req, &a, &forged, true)), err::SIGNATURE, "other records");
    assert_eq!(code(w.commit(&p, &req, &a, &s, true)), err::SIGNATURE, "other records, whatever session the prover names");
    assert_eq!(w.state(&req), rq::OPEN);
    assert!(!w.leaf_taken(&a, leaf));
    assert_eq!(w.balance(&w.token(&pk)), tokens, "no bond moved");
    w.rewrite(&p, &req, &bytes, &s.records);
    w.commit(&p, &req, &a, &s, true).unwrap();
    assert_eq!(w.data(&req)[rq::RESP_COMMIT..rq::RESP_COMMIT + 32], s.resp_commit());
}

/// Fix 8 (lifecycle K4): the release window is `RELEASE_WINDOW_SLOTS` from the commit-by slot the
/// seat signed, whenever in its bound the prover committed. Two sessions endorsed at one slot, one
/// committed at once and one in the last slot before the commit-by slot, have the same window: a
/// release in its last slot lands, one a slot later is refused (DEADLINE), `Settle` is TOO_EARLY
/// through it and expires the request after it.
#[test]
fn the_release_window_runs_from_commit_by_whenever_the_prover_committed() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let (early, late) = (w.create(&w.terms(170)).unwrap(), w.create(&w.terms(171)).unwrap());
    let (se, sl) = (w.honest(&early, &pk, &a, 170, true), w.honest(&late, &pk, &a, 171, true));
    let (ee, el) = (w.endorsement(&early, &a, &se), w.endorsement(&late, &a, &sl));
    assert_eq!(ee.commit_by, el.commit_by);
    let commit_by = ee.commit_by;
    let end = rq::release_end(commit_by);
    assert_eq!(end, commit_by + rq::RELEASE_WINDOW_SLOTS);
    let (be, _) = w.sign(0, &ee);
    let (bl, _) = w.sign(0, &el);
    w.upload(&p, &early, &be, &se.records).unwrap();
    w.upload(&p, &late, &bl, &sl.records).unwrap();
    w.commit(&p, &early, &a, &se, false).unwrap();
    w.warp(commit_by - 1);
    w.commit(&p, &late, &a, &sl, false).unwrap();
    for req in [early, late] {
        assert_eq!(rq::release_end_of(&w.data(&req)), Some(end), "one window, from the commit-by slot");
    }
    w.warp(end);
    assert_eq!(code(w.settle(&early, &a, &pk)), err::TOO_EARLY, "the window's last slot");
    w.release(&early, &a, &se.masked(), &se.token).unwrap();
    assert_eq!(w.state(&early), rq::RELEASED, "released in the last slot of a window counted from commit-by");
    w.warp(end + 1);
    assert_eq!(code(w.release(&late, &a, &sl.masked(), &sl.token)), err::DEADLINE, "a slot after the window");
    w.past_release_end_and_deadline(&late);
    w.settle(&late, &a, &pk).unwrap();
    let d = w.data(&late);
    assert_eq!((d[rq::STATE], result_code(&d)), (rq::EXPIRED, rq::EXPIRED_UNRELEASED_BY_SEAT));
}

/// Coordinator (b): `Commit` refuses a seat whose key expires before the release window of the
/// endorsement's commit-by slot ends (SEAT_EXPIRED), and moves nothing: such a seat could not
/// release what it endorsed, and the missing release would be logged against it. An endorsement whose window ends in
/// the key's last slot commits.
#[test]
fn a_seat_whose_key_expires_inside_the_window_is_not_committed_with() {
    let mut w = World::new(1);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let commit_by = w.now().0 + COMMIT_WINDOW;
    let short = w.add_seat_expiring(1, rq::release_end(commit_by) - 1);
    let req = w.create(&Terms { seats: vec![short], ..w.terms(180) }).unwrap();
    let s = w.honest(&req, &pk, &short, 180, true);
    let e = w.endorsement(&req, &short, &s);
    assert_eq!(e.commit_by, commit_by);
    let (bytes, leaf) = w.sign(1, &e);
    w.upload(&p, &req, &bytes, &s.records).unwrap();
    assert_eq!(code(w.commit(&p, &req, &short, &s, false)), err::SEAT_EXPIRED);
    assert_eq!(w.state(&req), rq::OPEN);
    assert!(!w.leaf_taken(&short, leaf));
    let (bytes, _) = w.sign(1, &Endorsement { commit_by: commit_by - 1, ..e });
    w.write(&p, &req, 0, &bytes).unwrap();
    w.commit(&p, &req, &short, &s, false).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
}

// ---------------------------------------------------------------------------------------------
// Round 3: the engine axis, reopen, the template buffer.

/// The `pqtlsn/unreleased` event lines of the last transaction that landed.
fn unreleased_events(w: &World) -> Vec<Vec<u8>> {
    events(&w.logs).into_iter().filter(|e| e.starts_with(UNRELEASED)).collect()
}

/// Every field a commitment sets, zero: what `Reopen` leaves. [`a_reopen_undoes_every_byte_the_commit_wrote`]
/// derives the same set from the bytes a `Commit` changes, so a field `Commit` gains and `Reopen`
/// forgets fails there whether or not it is listed here.
fn uncommitted(d: &[u8]) -> bool {
    [
        (rq::SUBMITTER, 32),
        (rq::SEAT, 32),
        (rq::STATEMENT_DIGEST, 32),
        (rq::RESP_COMMIT, 32),
        (rq::SATS_COMMIT, 32),
        (rq::SEAT_OWNER, 32),
        (rq::SEAT_LINK_KEY, 32),
        (rq::PAD, 32),
        (rq::MASKED_COMMIT, 32),
        (rq::SEALED_PAD, rq::SEALED_PAD_LEN),
        (rq::BUFFER, 32),
        (rq::RELEASE_LOCK, 32),
        (rq::COMMIT_BY, 8),
        (rq::COMMIT_SLOT, 8),
        (rq::N_RECORDS, 4),
        (rq::BUFFER_LEN, 4),
        (rq::ENGINE, 1),
        (rq::OVER, 1),
        (rq::APPRAISAL, wa::appraisal::LEN),
    ]
    .iter()
    .all(|&(at, n)| d[at..at + n].iter().all(|x| *x == 0))
}

/// Review F10: `Reopen` puts back every byte a `Commit` changed in the request account but the
/// attempt's own bookkeeping (`ATTEMPT`, `OPENED_SLOT`, `STRUCK`, which `Commit` never writes): the
/// set is derived from the account before and after the `Commit`, not listed, so a field `Commit`
/// gains is covered at once. The `Commit` here sets every field it can at once: an attested seat
/// (the appraisal), a session that crosses the record limit (`OVER`) and the serving seat's link
/// key; each is checked nonzero after it, so the derivation covers them. The suite is the
/// request's own, declared at `CreateRequest`: no `Commit` writes it and `Reopen` keeps it. The sealed
/// fields are the sealed reopen's (`a_sealed_commitment_left_unreleased_reopens_with_its_sealed_fields_zeroed`).
#[test]
fn a_reopen_undoes_every_byte_the_commit_wrote() {
    let mut w = World::new(2);
    let (a, b) = (w.seat(0), w.seat(1));
    attest_in_place(&mut w, &a, &core::array::from_fn(|i| (i as u8) | 1));
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&Terms { seats: vec![a, b], limits: (1, 0), check: CHECKED, deadline_in: 5_000, ..w.terms(240) }).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 240, |s| records(s, &http(&body_of(400)), 200, false)[..2].to_vec());
    let before = w.data(&req);
    w.serve(0, &p, &req, &s, true).unwrap();
    let committed = w.data(&req);
    for (what, at, n) in [("SEAT_LINK_KEY", rq::SEAT_LINK_KEY, 32), ("OVER", rq::OVER, 1), ("APPRAISAL", rq::APPRAISAL, wa::appraisal::LEN)] {
        assert!(committed[at..at + n].iter().any(|x| *x != 0), "{what} is set by this Commit");
    }
    w.past_release_end(&req);
    w.reopen(&req, &pk).unwrap();
    let reopened = w.data(&req);
    let bookkeeping = [(rq::ATTEMPT, 4), (rq::OPENED_SLOT, 8), (rq::STRUCK, 1)];
    let ours = |i: usize| bookkeeping.iter().any(|&(at, n)| (at..at + n).contains(&i));
    let changed: Vec<usize> = (0..before.len()).filter(|&i| committed[i] != before[i]).collect();
    assert!(changed.iter().all(|&i| !ours(i)), "Commit writes none of the attempt's bookkeeping");
    let left: Vec<usize> = changed.iter().copied().filter(|&i| reopened[i] != before[i]).collect();
    assert_eq!(left, Vec::<usize>::new(), "bytes of the request account Commit wrote and Reopen left");
    assert!(uncommitted(&reopened) && reopened[rq::STATE] == rq::OPEN);
    let c = rq::SUITE_CHACHA20_POLY1305;
    assert_eq!((before[rq::SUITE], committed[rq::SUITE], reopened[rq::SUITE]), (c, c, c), "the declared suite, kept across the attempt");
}

fn attempt(d: &[u8]) -> u32 {
    u32::from_le_bytes(d[rq::ATTEMPT..rq::ATTEMPT + 4].try_into().unwrap())
}

/// Engine axis, at `Commit` (the backstop to the seat's hello): an asymmetric session of an
/// authenticated-only request (every pool request) is ENGINE, its endorsement's leaf untaken, the
/// bond unmoved and the buffer untaken; an authenticated one commits it, and an asymmetric session
/// commits a self-proving request that allows any engine. An engines byte with no meaning is
/// refused at `CreateRequest`.
#[test]
fn a_commit_under_an_engine_the_request_refuses_is_refused() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let only = w.create(&Terms { check: CHECKED, ..w.terms(200) }).unwrap();
    assert_eq!(w.data(&only)[rq::ENGINES], rq::ENGINES_AUTHENTICATED_ONLY, "a pool request");
    let s = w.session(&only, &pk, &a, ENGINE_ASYMMETRIC, 200, |s| records(s, &http("{\"data\":{\"price\":1}}"), 1 << 14, true));
    let e = w.endorsement(&only, &a, &s);
    let (bytes, leaf) = w.sign(0, &e);
    w.upload(&p, &only, &bytes, &s.records).unwrap();
    let tokens = w.balance(&w.token(&pk));
    assert_eq!(code(w.commit(&p, &only, &a, &s, true)), err::ENGINE);
    assert_eq!(w.state(&only), rq::OPEN);
    assert!(!w.leaf_taken(&a, leaf));
    assert_eq!(w.balance(&w.token(&pk)), tokens, "no bond moved");
    assert_eq!(w.data(&buffer_address(&pk, &only))[..32], [0; 32]);
    // An authenticated session of the same request commits.
    w.close_buffer(&only, &pk, Some(&p)).unwrap();
    let t = w.honest(&only, &pk, &a, 201, true);
    w.serve(0, &p, &only, &t, true).unwrap();
    assert_eq!(w.data(&only)[rq::ENGINE], ENGINE_AUTHENTICATED);
    // A self-proving request that allows any engine takes its requester's asymmetric session.
    let me = w.requester.insecure_clone();
    let any = w.create(&Terms { mode: rq::MODE_SELF, check: CHECKED, engines: rq::ENGINES_ANY, ..w.terms(202) }).unwrap();
    let s = w.session(&any, &me.pubkey(), &a, ENGINE_ASYMMETRIC, 202, |s| records(s, &http("{\"data\":{\"price\":1}}"), 1 << 14, true));
    w.serve(0, &me, &any, &s, false).unwrap();
    assert_eq!(w.data(&any)[rq::ENGINE], ENGINE_ASYMMETRIC);
    assert_eq!(code(w.create(&Terms { engines: 2, ..w.terms(203) })), err::POLICY, "an engines byte with no meaning");
}

/// Reopen under the authenticated engine (section 12.2): seats [A, B]; A endorses, the prover
/// commits, A does not release. Through the release end nothing reopens it; after it, `Reopen`
/// logs A as unreleased, strikes A, zeroes the commitment, counts the attempt and opens the request. A then
/// cannot serve it (STRUCK), not even with an endorsement of the new attempt; the prover closes its
/// old buffer (its maker, while the request is open) and B serves: released, FULFILLED, B's owner
/// paid and A's nothing.
#[test]
fn a_seat_that_does_not_release_is_struck_on_reopen_and_the_next_listed_seat_answers() {
    let mut w = World::new(2);
    let (a, b) = (w.seat(0), w.seat(1));
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&Terms { seats: vec![a, b], deadline_in: 5_000, ..w.terms(210) }).unwrap();
    let s = w.honest(&req, &pk, &a, 210, true);
    w.serve(0, &p, &req, &s, false).unwrap();
    let end = rq::release_end(w.slot_at(&req, rq::COMMIT_BY));
    w.warp(end);
    assert_eq!(code(w.reopen(&req, &pk)), err::TOO_EARLY, "the release end itself is the seat's");
    w.warp(end + 1);
    w.reopen(&req, &pk).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], attempt(&d), d[rq::STRUCK]), (rq::OPEN, 1, 0b01));
    assert!(uncommitted(&d), "every committed field zeroed");
    assert!(rq::struck(&d, &a.to_bytes()) && !rq::struck(&d, &b.to_bytes()));
    assert_eq!(unreleased_events(&w), [[UNRELEASED, req.as_ref(), a.as_ref()].concat()], "A is logged");
    assert_eq!(code(w.reopen(&req, &pk)), err::WRONG_STATE, "once");
    // A's endorsement of a fresh session of attempt 1: struck.
    let s2 = w.honest(&req, &pk, &a, 211, true);
    let e = w.endorse(0, &req, &s2);
    assert_eq!(code(w.write(&p, &req, 0, &e)), err::BUFFER, "the ended attempt's buffer is frozen");
    let e2 = w.close_buffer(&req, &pk, None).unwrap_err();
    assert_eq!(e2.instruction(), Some(&InstructionError::MissingRequiredSignature), "only its maker, while open");
    w.close_buffer(&req, &pk, Some(&p)).unwrap();
    w.upload(&p, &req, &e, &s2.records).unwrap();
    assert_eq!(code(w.commit(&p, &req, &a, &s2, false)), err::STRUCK);
    // B serves the reopened request.
    let sb = w.honest(&req, &pk, &b, 212, true);
    let eb = w.endorse(1, &req, &sb);
    w.rewrite(&p, &req, &eb, &sb.records);
    w.commit(&p, &req, &b, &sb, false).unwrap();
    w.release(&req, &b, &sb.masked(), &sb.token).unwrap();
    w.open(&req);
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::FULFILLED);
    assert_eq!(account::answer(&d).unwrap().seat, b.to_bytes());
    let paid = w.settle_books(&req, &b, &pk);
    assert_eq!(paid, [PROVER_FEE, 0, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT]);
}

/// Seat `seat` made attested in place (`st::ATTESTED_UNTIL` far ahead) with an attestation record
/// at its PDA, owned by the program, whose appraisal is `appraisal`: what `RegisterAttestedSeat`
/// leaves (`sol/client/tests/attest.rs` registers real test-PKI quotes; here the record's bytes
/// are chosen, so a copy is checked byte for byte). The record's address.
fn attest_in_place(w: &mut World, seat: &Address, appraisal: &[u8; wa::appraisal::LEN]) -> Address {
    let mut s = w.svm.get_account(seat).unwrap();
    s.data[st::ATTESTED_UNTIL..st::ATTESTED_UNTIL + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    w.svm.set_account(*seat, s).unwrap();
    let (record, bump) = pda_bump(&[wa::ATTEST_SEED, seat.as_ref()]);
    let mut d = vec![0u8; wa::attestation::LEN];
    d[..8].copy_from_slice(&wa::attestation::MAGIC);
    d[wa::attestation::SEAT..wa::attestation::SEAT + 32].copy_from_slice(seat.as_ref());
    d[wa::attestation::BUMP] = bump;
    d[wa::attestation::APPRAISAL..].copy_from_slice(appraisal);
    let lamports = w.svm.minimum_balance_for_rent_exemption(d.len());
    w.svm.set_account(record, Account { lamports, data: d, owner: PROGRAM, executable: false, rent_epoch: 0 }).unwrap();
    record
}

/// An attested seat's `Commit` copies its record's appraisal into the request
/// (`rq::APPRAISAL`), byte for byte; `Reopen` zeroes the copy with the rest of the commitment, and
/// the next seat's `Commit` (one that is not attested) leaves it zero. `Commit` of an attested seat
/// takes only its own record: another seat's, or the same bytes at an address that is not the
/// seat's PDA, is refused and moves nothing. Prints `Commit`'s compute units for the two seats.
#[test]
fn an_attested_seats_commit_copies_its_appraisal_and_reopen_zeroes_it() {
    let mut w = World::new(3);
    let (a, b, c) = (w.seat(0), w.seat(1), w.seat(2));
    let appraisal: [u8; wa::appraisal::LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
    let record = attest_in_place(&mut w, &a, &appraisal);
    let other = attest_in_place(&mut w, &c, &[0x5c; wa::appraisal::LEN]);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let copy = |w: &World, req: &Address| w.data(req)[rq::APPRAISAL..rq::APPRAISAL + wa::appraisal::LEN].to_vec();

    // Another seat's record, then the seat's own bytes at an address that is not its PDA: refused.
    let req = w.create(&Terms { seats: vec![a, b], deadline_in: 5_000, ..w.terms(230) }).unwrap();
    let s = w.honest(&req, &pk, &a, 230, true);
    let e = w.endorse(0, &req, &s);
    w.upload(&p, &req, &e, &s.records).unwrap();
    let elsewhere = Address::new_unique();
    let lookalike = w.svm.get_account(&record).unwrap();
    w.svm.set_account(elsewhere, lookalike).unwrap();
    for (what, wrong) in [("another seat's record", other), ("its bytes elsewhere", elsewhere), ("no record", pda(&[b"none"]))] {
        let mut ixn = w.commit_ix(&pk, &req, &a, &s, false);
        ixn.accounts[3] = rm(wrong);
        let f = w.send(&[ixn], &[&p]).unwrap_err();
        assert_eq!(f.instruction(), Some(&InstructionError::InvalidAccountData), "{what}");
        assert_eq!(w.state(&req), rq::OPEN, "{what}: nothing moved");
    }

    let cu_attested = w.commit(&p, &req, &a, &s, false).unwrap();
    assert_eq!(copy(&w, &req), appraisal, "the record's appraisal, byte for byte");
    w.past_release_end(&req);
    w.reopen(&req, &pk).unwrap();
    let d = w.data(&req);
    assert!(uncommitted(&d) && d[rq::STATE] == rq::OPEN, "every committed field zeroed, the appraisal with them");

    let sb = w.honest(&req, &pk, &b, 231, true);
    let eb = w.endorse(1, &req, &sb);
    w.close_buffer(&req, &pk, Some(&p)).unwrap();
    w.upload(&p, &req, &eb, &sb.records).unwrap();
    let cu_plain = w.commit(&p, &req, &b, &sb, false).unwrap();
    assert!(copy(&w, &req).iter().all(|&x| x == 0), "a seat that is not attested: zero");
    eprintln!("Commit of {} B of records, unbonded: attested seat {cu_attested} CU, not attested {cu_plain} CU", s.records.len());
}

/// An endorsement names its attempt: a session seat B endorsed in attempt 0 (its commit-by slot
/// still ahead) never commits attempt 1 after A's missing release reopened the request (SIGNATURE, the leaf
/// untaken, nothing moved). The same session endorsed for attempt 1 commits.
#[test]
fn an_endorsement_of_an_earlier_attempt_does_not_commit_the_reopened_request() {
    let mut w = World::new(2);
    let (a, b) = (w.seat(0), w.seat(1));
    let (p, q) = (w.provers[0].insecure_clone(), w.provers[1].insecure_clone());
    let req = w.create(&Terms { seats: vec![a, b], check: CHECKED, deadline_in: 5_000, ..w.terms(220) }).unwrap();
    let deadline = w.slot_at(&req, rq::DEADLINE_SLOT);
    // B endorses q's session of attempt 0 with a commit-by slot at the deadline. Its statement's
    // time is the clock's where the commitment lands, past a whole release window (`STATEMENT_SKEW`
    // would refuse it as STALE before the signature is read).
    let at_commit = w.now().1 as u64 + timing::at_most_ms(COMMIT_WINDOW + rq::RELEASE_WINDOW_SLOTS) / 1000;
    let t =
        w.session_at(at_commit, &req, &q.pubkey(), &b, ENGINE_AUTHENTICATED, 221, |s| records(s, &http("{\"data\":{\"price\":42}}"), 1 << 14, true));
    let old = Endorsement { commit_by: deadline, ..w.endorsement(&req, &b, &t) };
    assert_eq!(old.attempt, 0);
    let (old_bytes, old_leaf) = w.sign(1, &old);
    w.upload(&q, &req, &old_bytes, &t.records).unwrap();
    // p commits with A, which does not release: reopened.
    let s = w.honest(&req, &p.pubkey(), &a, 220, true);
    w.serve(0, &p, &req, &s, true).unwrap();
    w.past_release_end(&req);
    assert!(w.now().0 < old.commit_by, "the old endorsement's commit-by slot is still ahead");
    w.reopen(&req, &p.pubkey()).unwrap();
    assert_eq!(attempt(&w.data(&req)), 1);
    let tokens = w.balance(&w.token(&q.pubkey()));
    assert_eq!(code(w.commit(&q, &req, &b, &t, true)), err::SIGNATURE, "an endorsement of attempt 0");
    assert_eq!(w.state(&req), rq::OPEN);
    assert!(!w.leaf_taken(&b, old_leaf));
    assert_eq!(w.balance(&w.token(&q.pubkey())), tokens, "no bond moved");
    let (bytes, leaf) = w.sign(1, &Endorsement { attempt: 1, ..old });
    w.write(&q, &req, 0, &bytes).unwrap();
    w.commit(&q, &req, &b, &t, true).unwrap();
    assert!(w.leaf_taken(&b, leaf));
    assert_eq!(w.data(&req)[rq::SUBMITTER..rq::SUBMITTER + 32], q.pubkey().to_bytes());
}

/// After the release end, `Reopen` acts strictly before the deadline and `Settle` at or after it:
/// at no slot do both land, and at the release end itself neither does (the seat's release still
/// may). A commitment whose release end is past the deadline never reopens: it expires.
#[test]
fn reopen_and_settle_partition_the_slots_after_release_end() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&Terms { deadline_in: 2_000, ..w.terms(230) }).unwrap();
    let deadline = w.slot_at(&req, rq::DEADLINE_SLOT);
    let s = w.honest(&req, &pk, &a, 230, true);
    w.serve(0, &p, &req, &s, false).unwrap();
    let end = rq::release_end(w.slot_at(&req, rq::COMMIT_BY));
    assert!(end + 2 < deadline);
    let reopen = w.reopen_ix(&req, &pk);
    let settle = w.settle_ix(&req, &a, &pk);
    let release = w.release_ix(&req, &a, &s.masked(), &s.token);
    for (slot, want_reopen, want_settle) in [
        (end, Err(err::TOO_EARLY), Err(err::TOO_EARLY)),
        (end + 1, Ok(()), Err(err::TOO_EARLY)),
        (deadline - 1, Ok(()), Err(err::TOO_EARLY)),
        (deadline, Err(err::DEADLINE), Ok(())),
        (deadline + 1, Err(err::DEADLINE), Ok(())),
    ] {
        w.warp(slot);
        assert_eq!(w.lands(reopen.clone()), want_reopen, "reopen at {slot}");
        assert_eq!(w.lands(settle.clone()), want_settle, "settle at {slot}");
        assert!(want_reopen.is_err() || want_settle.is_err(), "both at {slot}");
    }
    w.warp(end);
    assert_eq!(w.lands(release), Ok(()), "the seat's release lands at the release end");
    // A commit-by slot at the deadline: its release end is past it, so it only expires.
    let late = w.create(&Terms { deadline_in: 2_000, ..w.terms(231) }).unwrap();
    let deadline = w.slot_at(&late, rq::DEADLINE_SLOT);
    let s = w.honest(&late, &pk, &a, 231, true);
    let (bytes, _) = w.sign(0, &Endorsement { commit_by: deadline, ..w.endorsement(&late, &a, &s) });
    w.upload(&p, &late, &bytes, &s.records).unwrap();
    w.commit(&p, &late, &a, &s, false).unwrap();
    w.warp(rq::release_end(deadline) + 1);
    assert_eq!(code(w.reopen(&late, &pk)), err::DEADLINE);
    w.settle(&late, &a, &pk).unwrap();
    let d = w.data(&late);
    assert_eq!((d[rq::STATE], result_code(&d)), (rq::EXPIRED, rq::EXPIRED_UNRELEASED_BY_SEAT));
}

/// Under the asymmetric engine (a self-proving request, the only kind that allows it) the chain
/// cannot tell a seat that did not release from a failed proof: `Reopen` logs nobody and strikes nobody, and the
/// same seat serves the next attempt. The prover is the requester, so the loop this leaves open
/// is its own.
#[test]
fn reopen_under_the_asymmetric_engine_strikes_nobody() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.requester.insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&Terms { mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, deadline_in: 5_000, ..w.terms(240) }).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_ASYMMETRIC, 240, |s| records(s, &http("{\"data\":{\"price\":1}}"), 1 << 14, true));
    w.serve(0, &p, &req, &s, false).unwrap();
    w.past_release_end(&req);
    w.reopen(&req, &pk).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], attempt(&d), d[rq::STRUCK]), (rq::OPEN, 1, 0));
    assert!(uncommitted(&d));
    assert!(unreleased_events(&w).is_empty(), "nobody is logged");
    w.close_buffer(&req, &pk, Some(&p)).unwrap();
    let t = w.honest(&req, &pk, &a, 241, true);
    w.serve(0, &p, &req, &t, false).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED, "the same seat serves the next attempt");
}

/// The committing prover's bond comes back at `Reopen` (only to a DREGG account of its own), the
/// escrow is whole again, and the next attempt's prover posts its own bond, paid out by the table
/// at settlement. A request whose only seat is struck can never be committed: it settles at once,
/// before its deadline, everything to the requester.
#[test]
fn reopen_returns_the_bond() {
    let mut w = World::new(2);
    let (a, b) = (w.seat(0), w.seat(1));
    let (p, q) = (w.provers[0].insecure_clone(), w.provers[1].insecure_clone());
    let req = w.create(&Terms { seats: vec![a, b], check: CHECKED, deadline_in: 5_000, ..w.terms(250) }).unwrap();
    let start = w.balance(&w.token(&p.pubkey()));
    let s = w.honest(&req, &p.pubkey(), &a, 250, true);
    w.serve(0, &p, &req, &s, true).unwrap();
    assert_eq!(w.balance(&escrow_address(&req)), ESCROWED + BOND);
    w.past_release_end(&req);
    let f = w.reopen(&req, &q.pubkey()).unwrap_err();
    assert_eq!(f.instruction(), Some(&InstructionError::InvalidAccountData), "another key's account");
    w.reopen(&req, &p.pubkey()).unwrap();
    assert_eq!(w.balance(&w.token(&p.pubkey())), start, "the bond is back");
    assert_eq!(w.balance(&escrow_address(&req)), ESCROWED, "the escrow is whole");
    let t = w.honest(&req, &q.pubkey(), &b, 251, true);
    w.serve(1, &q, &req, &t, true).unwrap();
    w.release(&req, &b, &t.masked(), &t.token).unwrap();
    w.open(&req);
    let paid = w.settle_books(&req, &b, &q.pubkey());
    assert_eq!(paid, [PROVER_FEE + BOND, 0, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT]);

    // One listed seat, struck: settled at once, before the deadline.
    let one = w.create(&Terms { check: CHECKED, deadline_in: 5_000, ..w.terms(252) }).unwrap();
    let s = w.honest(&one, &p.pubkey(), &a, 252, true);
    w.serve(0, &p, &one, &s, true).unwrap();
    w.past_release_end(&one);
    w.reopen(&one, &p.pubkey()).unwrap();
    assert!(w.now().0 < w.slot_at(&one, rq::DEADLINE_SLOT));
    let paid = w.settle_books(&one, &a, &p.pubkey());
    let d = w.data(&one);
    assert_eq!((d[rq::STATE], result_code(&d)), (rq::EXPIRED, rq::EXPIRED_UNCOMMITTED));
    assert_eq!(paid, [0, ESCROWED, 0, 0, 0]);
}

/// The pool template in its own buffer: `CreateRequest` refuses a template buffer whose bytes do
/// not hash to the request's template (TEMPLATE) and one of another key (BUFFER); the accepted one
/// is frozen (its head the request: `Write` refuses it), is never a
/// response buffer (`Commit` derives another address), closes only with its request (IN_USE before)
/// and returns its rent to the request's payer then. An untaken template buffer closes by its maker
/// alone.
#[test]
fn a_template_buffer_must_hash_to_the_template_and_is_frozen_at_creation() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let me = w.requester.insecure_clone();
    let t = w.terms(260);
    let req = request_address(&me.pubkey(), 260);
    let tpl = template_address(&me.pubkey(), &req);
    let good = template_of(REQUEST_TEXT);
    let mut other = good.clone();
    *other.last_mut().unwrap() ^= 1;
    w.upload_template(&req, &other).unwrap();
    assert_eq!(code(w.create_only(&t)), err::TEMPLATE, "other bytes");
    assert_eq!(w.data(&tpl)[..32], [0; 32], "not taken");
    // A stranger cannot close it; its maker can.
    let f = w.close_buffer_at(&req, tpl, &me.pubkey(), None).unwrap_err();
    assert_eq!(f.instruction(), Some(&InstructionError::MissingRequiredSignature));
    w.close_buffer_at(&req, tpl, &me.pubkey(), Some(&me)).unwrap();
    assert!(w.data(&tpl).is_empty());
    // A template buffer of another key in its place.
    let p = w.provers[0].insecure_clone();
    let theirs = template_address(&p.pubkey(), &req);
    w.make_buffer(&p, theirs, &rq::template_seed(&req.to_bytes()), rq::BUFFER_HEAD + good.len()).unwrap();
    w.write_to(&p, &req, theirs, 0, &good).unwrap();
    let mut ixn = {
        w.upload_template(&req, &good).unwrap();
        w.create_ix(&t)
    };
    let at = ixn.accounts.iter().position(|m| m.pubkey == tpl).unwrap();
    ixn.accounts[at] = wm(theirs);
    assert_eq!(code(w.send(&[ixn], &[&me])), err::BUFFER, "another key's template buffer");
    // The right one.
    w.create_only(&t).unwrap();
    let d = w.data(&req);
    assert_eq!(rq::request_template(&Keccak256, &req.to_bytes(), &d, &w.data(&tpl)), Some(&good[..]));
    assert_eq!(usize::from(u16::from_le_bytes(d[rq::TEMPLATE_LEN..rq::TEMPLATE_LEN + 2].try_into().unwrap())), good.len());
    assert_eq!(code(w.write_to(&me, &req, tpl, 0, b"POST")), err::BUFFER, "frozen at creation");
    assert_eq!(code(w.close_buffer_at(&req, tpl, &me.pubkey(), Some(&me))), err::IN_USE, "it lives with its request");
    // The requester as a pool prover, presenting its template buffer as a response buffer: the
    // program derives the response buffer's address itself.
    let s = w.honest(&req, &me.pubkey(), &a, 26, true);
    let mut ixn = w.commit_ix(&me.pubkey(), &req, &a, &s, false);
    ixn.accounts[3] = wm(tpl);
    assert_eq!(code(w.send(&[ixn], &[&me])), err::BUFFER, "never a response buffer");
    // Settled and closed: the template's rent, with the request's and the escrow's, to the payer
    // (the transaction fee is the payer's too).
    w.warp(w.slot_at(&req, rq::DEADLINE_SLOT) + 1);
    w.settle(&req, &a, &me.pubkey()).unwrap();
    let rent: u64 = [tpl, req, escrow_address(&req)].iter().map(|x| w.svm.get_balance(x).unwrap()).sum();
    let before = w.svm.get_balance(&w.payer.pubkey()).unwrap();
    w.close_request(&req).unwrap();
    assert!(w.data(&tpl).is_empty() && w.data(&req).is_empty());
    assert_eq!(w.svm.get_balance(&w.payer.pubkey()).unwrap(), before + rent - 5_000 * 2);
}

/// Measured: `CreateRequest` of a pool request with a 12 KB template, and `Reopen` with the bond
/// returned and the seat struck, printed (DESIGN section 10).
#[test]
fn reopen_and_create_with_a_large_template_compute_units() {
    const BIG: &[u8] = &{
        let mut t = [b'x'; 12 * 1024];
        let head = b"POST /v1/price HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 12218\r\n\r\n";
        let mut i = 0;
        while i < head.len() {
            t[i] = head[i];
            i += 1;
        }
        t
    };
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let me = w.requester.insecure_clone();
    let t = Terms { texts: vec![BIG], check: CHECKED, ..w.terms(270) };
    let req = request_address(&me.pubkey(), 270);
    let template = template_of(BIG);
    w.upload_template(&req, &template).unwrap();
    let create = w.send(&[w.create_ix(&t)], &[&me]).unwrap();
    eprintln!("CreateRequest with a {} B template: {create} CU", template.len());
    assert_eq!(rq::request_template(&Keccak256, &req.to_bytes(), &w.data(&req), &w.data(&template_address(&me.pubkey(), &req))), Some(&template[..]));
    let req = w.create(&Terms { check: CHECKED, deadline_in: 5_000, ..w.terms(271) }).unwrap();
    let s = w.honest(&req, &p.pubkey(), &a, 27, true);
    w.serve(0, &p, &req, &s, true).unwrap();
    w.past_release_end(&req);
    let cu = w.reopen(&req, &p.pubkey()).unwrap();
    eprintln!("Reopen (bond returned, seat struck): {cu} CU");
}

/// `CloseSeat` closes the seat account: its whole rent goes to the owner and nothing stays at the
/// address. A request the seat released before the close recorded the owner at `Commit`
/// (`rq::SEAT_OWNER`), so `Settle` pays that owner the seat fee though the seat account is gone.
/// The seat's own contents cannot come back at the address: they carry its first key, whose record
/// outlives the seat (`KEY_USED`), and the address stays empty.
#[test]
fn a_closed_seat_returns_its_rent_and_what_it_released_still_pays_its_owner() {
    let mut w = World::new(0);
    let owner = Keypair::new();
    let (a, _) = w.add_seat_by(&owner, 0, SEAT_EXPIRY).unwrap();
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&w.terms(400)).unwrap();
    let s = w.honest(&req, &pk, &a, 40, true);
    w.serve(0, &p, &req, &s, false).unwrap();
    assert_eq!(w.data(&req)[rq::SEAT_OWNER..rq::SEAT_OWNER + 32], owner.pubkey().to_bytes(), "Commit records the seat's owner");
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    w.open(&req);
    assert_eq!(w.state(&req), rq::FULFILLED);
    let rent = w.svm.get_account(&a).unwrap().lamports;
    assert_eq!(rent, w.svm.minimum_balance_for_rent_exemption(st::len(key(0).height())), "a seat's rent");
    let before = w.svm.get_account(&owner.pubkey()).unwrap().lamports;
    let close = Instruction { program_id: PROGRAM, accounts: vec![AccountMeta::new(owner.pubkey(), true), wm(a)], data: vec![ix::CLOSE_SEAT] };
    let cu = w.send(&[close], &[&owner]).unwrap();
    eprintln!("CloseSeat: {cu} CU");
    assert!(w.svm.get_account(&a).is_none_or(|x| x.lamports == 0 && x.data.is_empty()), "nothing stays at the address");
    assert_eq!(w.svm.get_account(&owner.pubkey()).unwrap().lamports, before + rent, "the whole rent back (the world's payer pays the fee)");
    assert_eq!(w.settle_books(&req, &a, &pk), [PROVER_FEE, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT], "the seat fee to the owner");
    // The same contents again, at the same address: refused, and the address stays empty.
    let first = key(0).public_key();
    let created = st::created(&GENESIS, &first, key(0).height() as u8, SEAT_EXPIRY, &LINK_KEY);
    let (again, bump) = seat_address(&owner.pubkey(), &created);
    assert_eq!(again, a);
    let ixn = Instruction {
        program_id: PROGRAM,
        accounts: vec![AccountMeta::new(owner.pubkey(), true), wm(a), wm(pda(&[account::KEY_SEED, &first[..20], &first[20..]])), rm(SYSTEM)],
        data: ix::create_seat(&created, bump).to_vec(),
    };
    assert_eq!(code(w.send(&[ixn], &[&owner])), err::KEY_USED);
    assert!(w.svm.get_account(&a).is_none_or(|x| x.lamports == 0 && x.data.is_empty()));
}

/// Compute units of a `create_program_address` attempt, as `find_program_address` pays it for
/// every bump it tries.
const PDA_ATTEMPT_CU: u64 = 1_500;
/// What `CreateRequest` of `World::terms` takes (one query, a pool request), measured (LiteSVM
/// 0.18.3, 2026-12-12: 25,359), whatever its requester and nonce, with room above that.
const CREATE_REQUEST_CU: u64 = 25_500;
/// What `CreateSeat` takes past the search for its key's record, measured the same way (7,606),
/// whatever its owner, with room above that.
const CREATE_SEAT_CU: u64 = 7_700;

/// `CreateRequest` and `CreateSeat` search for no address the client names: the request's, its
/// escrow's and the seat's are each checked with one `create_program_address` of the bump in the
/// data, and stored. So a `CreateRequest` costs the same whatever the bumps of its addresses, and
/// a `CreateSeat` the same whatever its owner, plus the one search the program still makes, for
/// its key's record at the canonical bump (a key has one record address: what `KEY_USED` rests
/// on), [`PDA_ATTEMPT_CU`] for each bump below 255 it tries. A bump that does not give the account
/// passed creates nothing.
#[test]
fn create_request_and_create_seat_check_the_bumps_they_are_given() {
    let mut w = World::new(0);
    // Seats with keys 0 and 1 (their records' bumps differ), at a seat bump of 255 and below it.
    let mut base = Vec::new();
    for k in 0..2 {
        let pk = key(k).public_key();
        let created = st::created(&GENESIS, &pk, 10, SEAT_EXPIRY, &LINK_KEY);
        let owner = std::iter::repeat_with(Keypair::new).find(|o| (seat_address(&o.pubkey(), &created).1 == 255) == (k % 2 == 0)).unwrap();
        let (seat, bump) = seat_address(&owner.pubkey(), &created);
        if k == 0 {
            // The seat's bump off by one: the address it gives is not the seat passed.
            let mut ixn = Instruction {
                program_id: PROGRAM,
                accounts: vec![AccountMeta::new(owner.pubkey(), true), wm(seat), wm(pda(&[account::KEY_SEED, &pk[..20], &pk[20..]])), rm(SYSTEM)],
                data: ix::create_seat(&created, bump).to_vec(),
            };
            *ixn.data.last_mut().unwrap() = bump.wrapping_sub(1);
            w.svm.airdrop(&owner.pubkey(), 10_000_000_000).unwrap();
            let f = w.send(&[ixn], &[&owner]).unwrap_err();
            assert_eq!(f.instruction(), Some(&InstructionError::InvalidSeeds), "{}", f.logs.join("\n"));
            assert!(w.data(&seat).is_empty(), "no seat");
        }
        let (_, cu) = w.add_seat_by(&owner, k, SEAT_EXPIRY).unwrap();
        assert_eq!(w.data(&seat)[st::BUMP], bump, "the bump given is the one stored");
        let key_bump = pda_bump(&[account::KEY_SEED, &pk[..20], &pk[20..]]).1;
        eprintln!("CreateSeat, key {k} (seat bump {bump}, key record bump {key_bump}): {cu} CU");
        base.push(cu - PDA_ATTEMPT_CU * u64::from(255 - key_bump));
    }
    assert!(base.iter().all(|b| *b == base[0]), "CreateSeat past its key's search: {base:?}");
    assert!(base[0] <= CREATE_SEAT_CU, "CreateSeat past its key's search: {} CU", base[0]);
    // Requests whose addresses' bumps are 255, 254 and lower.
    let me = w.requester.insecure_clone();
    let bumps = |nonce: u64| {
        let (req, b) = pda_bump(&[account::REQUEST_SEED, me.pubkey().as_ref(), &nonce.to_le_bytes()]);
        (b, pda_bump(&[account::ESCROW_SEED, req.as_ref()]).1)
    };
    let mut cus = Vec::new();
    for want in [255u8, 254, 253] {
        // The first nonce whose request bump is `want` (255, 254), or at most 253.
        let nonce = (300..).find(|n| bumps(*n).0.max(253) == want).unwrap();
        let t = w.terms(nonce);
        let req = request_address(&me.pubkey(), nonce);
        w.upload_template(&req, &list_of(&t.texts)).unwrap();
        let ixn = w.create_ix(&t);
        if want == 255 {
            for at in [1, 2] {
                let mut bad = ixn.clone();
                bad.data[at] = bad.data[at].wrapping_sub(1);
                let f = w.send(&[bad], &[&me]).unwrap_err();
                assert_eq!(f.instruction(), Some(&InstructionError::InvalidSeeds), "{}", f.logs.join("\n"));
                assert!(w.data(&req).is_empty() && w.data(&escrow_address(&req)).is_empty(), "nothing created");
            }
        }
        let cu = w.send(&[ixn], &[&me]).unwrap();
        let r = w.data(&req);
        assert_eq!((r[rq::BUMP], r[rq::ESCROW_BUMP]), bumps(nonce), "the bumps given are the ones stored");
        eprintln!("CreateRequest, bumps {:?}: {cu} CU", bumps(nonce));
        cus.push(cu);
    }
    assert!(cus.iter().all(|c| *c == cus[0]), "CreateRequest: {cus:?}");
    assert!(cus[0] <= CREATE_REQUEST_CU, "CreateRequest: {} CU", cus[0]);
}

// ---------------------------------------------------------------------------------------------
// Review fixes (round 3 reviews).

/// Kimi F1, GLM R2: a pool request is authenticated-only. `CreateRequest` of a pool request that
/// allows any engine is MODE and creates nothing (no request account, no escrow, the requester's
/// tokens unmoved, its template buffer untaken); the same request, authenticated-only, is created;
/// a self-proving request that allows any engine is created too.
#[test]
fn a_pool_request_that_allows_the_asymmetric_engine_is_refused() {
    let mut w = World::new(1);
    let me = w.requester.pubkey();
    let tokens = w.balance(&w.token(&me));
    let req = request_address(&me, 290);
    assert_eq!(code(w.create(&Terms { engines: rq::ENGINES_ANY, ..w.terms(290) })), err::MODE);
    assert!(w.data(&req).is_empty() && w.data(&escrow_address(&req)).is_empty(), "nothing created");
    assert_eq!(w.balance(&w.token(&me)), tokens, "nothing escrowed");
    assert_eq!(w.data(&template_address(&me, &req))[..32], [0; 32], "the template buffer is not taken");
    let t = w.terms(290);
    w.create_only(&t).unwrap();
    assert_eq!(w.data(&req)[rq::ENGINES], rq::ENGINES_AUTHENTICATED_ONLY);
    let mine = w.create(&Terms { mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, ..w.terms(291) }).unwrap();
    assert_eq!(w.data(&mine)[rq::ENGINES], rq::ENGINES_ANY);
}

/// Kimi F2: `Commit` takes a statement whose time is within `rq::STATEMENT_SKEW` of the cluster's
/// clock, the seat's own skew plus the largest buffer's commit window at the program's slot time.
/// The seat endorses at its clock a statement proposed `STATEMENT_TIME_SKEW` earlier (the oldest
/// it signs) with the largest commit window; the cluster's slots and clock advance together, and
/// the prover commits in the window's last slot: taken. A statement one second older than the
/// bound, or one second ahead of it, is STALE there and moves nothing.
#[test]
fn a_commit_in_the_largest_commit_window_takes_the_oldest_statement_a_seat_signs() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let p = w.provers[0].insecure_clone();
    let pk = p.pubkey();
    let req = w.create(&Terms { deadline_in: 5_000, ..w.terms(300) }).unwrap();
    let (endorsed_at, seat_clock) = w.now();
    let commit_by = endorsed_at + rq::MAX_COMMIT_WINDOW_SLOTS;
    let body = http("{\"data\":{\"price\":7}}");
    let honest = w.session_at(seat_clock as u64 - STATEMENT_TIME_SKEW, &req, &pk, &a, ENGINE_AUTHENTICATED, 30, |s| records(s, &body, 1 << 14, true));
    w.warp(commit_by - 1);
    let (_, clock) = w.now();
    assert!(clock.abs_diff(seat_clock) > 300, "the window is longer than 300 s");
    let stale = |w: &World, t: u64, tag: u8| w.session_at(t, &req, &pk, &a, ENGINE_AUTHENTICATED, tag, |s| records(s, &body, 1 << 14, true));
    let cases = [
        ("a second older", stale(&w, clock as u64 - rq::STATEMENT_SKEW - 1, 31)),
        ("a second ahead", stale(&w, clock as u64 + rq::STATEMENT_SKEW + 1, 32)),
    ];
    for (i, (what, s)) in cases.iter().enumerate() {
        let (bytes, leaf) = w.sign(0, &Endorsement { commit_by, ..w.endorsement(&req, &a, s) });
        if i == 0 {
            w.upload(&p, &req, &bytes, &s.records).unwrap();
        } else {
            w.rewrite(&p, &req, &bytes, &s.records);
        }
        assert_eq!(code(w.commit(&p, &req, &a, s, false)), 14, "STALE: {what}");
        assert_eq!(w.state(&req), rq::OPEN, "{what}");
        assert!(!w.leaf_taken(&a, leaf), "{what}");
    }
    let (bytes, leaf) = w.sign(0, &Endorsement { commit_by, ..w.endorsement(&req, &a, &honest) });
    w.rewrite(&p, &req, &bytes, &honest.records);
    w.commit(&p, &req, &a, &honest, false).unwrap();
    assert!(w.leaf_taken(&a, leaf));
    assert_eq!((w.state(&req), w.slot_at(&req, rq::COMMIT_SLOT), w.slot_at(&req, rq::COMMIT_BY)), (rq::COMMITTED, commit_by - 1, commit_by));
}

// ---------------------------------------------------------------------------------------------
// Batches: several requests a session, each response's own entry, the response limit
// (`BATCH_BUILD_2026-12-12.md` §1.3, §2).

/// Four GETs, the last closing the connection: one request record each.
const BATCH: [&[u8]; 4] = [
    b"GET /v1/price?symbol=A HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    b"GET /v1/price?symbol=B HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    b"GET /v1/price?symbol=C HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    b"GET /v1/price?symbol=D HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n",
];

/// The `i`th response of a batch: a price of `40 + i`.
fn priced(i: usize) -> Vec<u8> {
    http(&format!("{{\"data\":{{\"price\":{}}}}}", 40 + i))
}

/// `parts` as the server sends them under `sats`, each in records of at most `size` plaintext
/// bytes of its own, numbered on across them, then a `close_notify` if `close`.
fn each_in_records(sats: &[u8; 32], parts: &[Vec<u8>], size: usize, close: bool) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = parts.iter().flat_map(|p| p.chunks(size)).enumerate().map(|(i, c)| seal(sats, i as u64, c, 23)).collect();
    if close {
        out.push(seal(sats, out.len() as u64, &[1, 0], 21));
    }
    out
}

/// A 429 with a JSON body, as a rate limiter answers.
fn too_many() -> Vec<u8> {
    let body = "{\"error\":\"slow down\"}";
    format!("HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

impl World {
    /// A checked (`tags+close`) pool request of the first `n` requests of [`BATCH`].
    fn batch_terms(&self, nonce: u64, n: usize) -> Terms {
        Terms { texts: BATCH[..n].to_vec(), check: CHECKED_CLOSE, ..self.terms(nonce) }
    }

    /// Response `i` of `req` as a consumer reads it: its `Date` and query 0's value, its results
    /// account read at the address derived for it.
    fn response(&self, req: &Address, i: usize) -> Option<(u64, Vec<u8>)> {
        let d = self.data(req);
        let at = results_address(&self.requester.pubkey(), req);
        let r = self.data(&at);
        account::response(&Sha, &PROGRAM.to_bytes(), &d, &req.to_bytes(), account::Results { address: at.to_bytes(), data: &r }, i)
            .map(|x| (x.date_unix, x.value(0).unwrap().value.to_vec()))
    }

    /// `p` commits `s` for `req`, seat 0 endorsing, bonded; the seat releases; anyone opens.
    fn serve_and_open(&mut self, p: &Keypair, req: &Address, s: &Session) {
        self.serve(0, p, req, s, true).unwrap();
        let a = self.seat(0);
        self.release(req, &a, &s.masked(), &s.token).unwrap();
        self.open(req);
    }
}

/// P9 and N5: a batch of four whose stream holds two whole responses, then the server's
/// `close_notify` (the prover sent two of its four requests and waited, or the server closed
/// early: the chain cannot tell them apart). NO_ANSWER INCOMPLETE: nobody is paid, the bond goes
/// back, and the two responses read on their own. The control: the four responses, FULFILLED, both
/// workers paid, each response read.
#[test]
fn incomplete_pays_nobody_and_keeps_its_entries() {
    let mut w = World::new(1);
    let (a, p) = (w.seat(0), w.provers[0].insecure_clone());
    let pk = p.pubkey();
    let req = w.create(&w.batch_terms(400, 4)).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 40, |s| records(s, &(0..4).flat_map(priced).collect::<Vec<u8>>(), 1 << 14, true));
    w.serve_and_open(&p, &req, &s);
    let d = w.data(&req);
    assert_eq!((w.state(&req), result_code(&d), d[rq::RESPONSES]), (rq::FULFILLED, 0, 4));
    for i in 0..4 {
        let (date, v) = w.response(&req, i).unwrap();
        assert_eq!((date != 0, v), (true, format!("{}", 40 + i).into_bytes()), "response {i}");
    }
    assert_eq!(w.response(&req, 4), None);
    assert_eq!(w.settle_books(&req, &a, &pk), [PROVER_FEE + BOND, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT]);

    let req = w.create(&w.batch_terms(401, 4)).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 41, |s| records(s, &(0..2).flat_map(priced).collect::<Vec<u8>>(), 1 << 14, true));
    w.serve_and_open(&p, &req, &s);
    let d = w.data(&req);
    assert_eq!((w.state(&req), result_code(&d), d[rq::RESPONSES]), (rq::NO_ANSWER, rq::INCOMPLETE, 2));
    assert_eq!(w.response(&req, 0).unwrap().1, b"40");
    assert_eq!(w.response(&req, 1).unwrap().1, b"41");
    assert_eq!(w.response(&req, 2), None, "never answered");
    assert_eq!(w.settle_books(&req, &a, &pk), [BOND, ESCROWED, 0, 0], "nobody paid, the bond back");
    // The results account closes with the request, its rent to the payer.
    let results = results_address(&w.requester.pubkey(), &req);
    w.close_buffer(&req, &pk, None).unwrap();
    w.close_request(&req).unwrap();
    assert!(w.data(&results).is_empty() && w.data(&req).is_empty());
}

/// N4: the third of four responses is a 429. UNANSWERED with that response's code and index; the
/// other three read on their own, the 429 does not. Paid as UNANSWERED: under `PAY_ON_ANSWER` both
/// workers.
#[test]
fn a_429_in_the_middle_leaves_the_other_entries_good() {
    let mut w = World::new(1);
    let (a, p) = (w.seat(0), w.provers[0].insecure_clone());
    let pk = p.pubkey();
    let req = w.create(&w.batch_terms(410, 4)).unwrap();
    let stream = [priced(0), priced(1), too_many(), priced(3)].concat();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 42, |s| records(s, &stream, 100, true));
    w.serve_and_open(&p, &req, &s);
    let d = w.data(&req);
    assert_eq!((w.state(&req), result_code(&d)), (rq::UNANSWERED, pqtlsn_sol_extract::Error::BadStatus.code() as u32));
    assert_eq!((d[rq::RESULT_RESPONSE], d[rq::RESULT_QUERY], d[rq::RESPONSES]), (2, 0, 4));
    for (i, want) in [(0, Some(b"40".to_vec())), (1, Some(b"41".to_vec())), (2, None), (3, Some(b"43".to_vec()))] {
        assert_eq!(w.response(&req, i).map(|r| r.1), want, "response {i}");
    }
    assert_eq!(account::answer(&d), None, "the request as a whole is unanswered");
    assert_eq!(account::negative(&d), None, "a batch's negative is read response by response");
    assert_eq!(w.settle_books(&req, &a, &pk), [PROVER_FEE + BOND, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT]);
}

/// Review F8: a response that ends inside a record whose tag then fails wrote its rows into the
/// results account as it ended; the conclusion zeroes them with its entry, so a reader that reads
/// the rows directly never sees values of a response that did not count. A batch of two, unchecked:
/// response 0 in record 0, response 1 in record 1, whose tag fails: NO_ANSWER (a bad tag), one
/// response read whole; its value stands, response 1's row is zero.
#[test]
fn rows_of_a_response_in_a_failed_record_are_zeroed_at_the_conclusion() {
    let mut w = World::new(1);
    let (a, p) = (w.seat(0), w.provers[0].insecure_clone());
    let pk = p.pubkey();
    let req = w.create(&Terms { check: 0, ..w.batch_terms(415, 2) }).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 49, |s| {
        let mut r = each_in_records(s, &[priced(0), priced(1)], 1 << 14, false);
        let last = r[1].len() - 1;
        r[1][last] ^= 1;
        r
    });
    w.serve(0, &p, &req, &s, false).unwrap();
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    w.open(&req);
    let d = w.data(&req);
    assert_eq!((w.state(&req), result_code(&d), d[rq::RESPONSES]), (rq::NO_ANSWER, 0x100 | 1, 1));
    let rows = w.data(&results_address(&w.requester.pubkey(), &req));
    assert_eq!(rows[..rq::RESULTS_HEAD], req.to_bytes());
    assert!(rows[rq::RESULTS_HEAD..].iter().all(|x| *x == 0), "response 1's row, written as it ended, is zero");
    assert_eq!(w.response(&req, 0).unwrap().1, b"40");
    assert_eq!(w.response(&req, 1), None);
}

/// R9 and N6: the server sends more than the limit. The prover commits through the record that
/// crosses it (no `close_notify`): UNANSWERED OVER_LIMIT under `tags+close`, both workers paid
/// under `PAY_ON_ANSWER`, the bond back, and the responses before the crossing read on their own.
/// The control: the same records under a limit they do not cross are a prover's cut, FAULTED
/// (`NO_CLOSE`), the bond to the requester.
#[test]
fn an_over_limit_stream_is_paid_and_not_faulted_under_tags_close() {
    use pqtlsn_wire::check::NO_CLOSE;
    let mut w = World::new(1);
    let (a, p) = (w.seat(0), w.provers[0].insecure_clone());
    let pk = p.pubkey();
    // Each response in two records: records 0..3 hold responses 0 and 1, record 3 crosses a
    // three-record limit.
    let parts: Vec<Vec<u8>> = (0..4).map(priced).collect();
    let half = priced(0).len().div_ceil(2);
    let cut = |s: &[u8; 32]| each_in_records(s, &parts, half, true)[..4].to_vec();
    for (nonce, limits, state, code, paid) in [
        (420, (3, 0), rq::UNANSWERED, rq::OVER_LIMIT, [PROVER_FEE + BOND, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT]),
        (421, (0, 0), rq::FAULTED, 3 << 8 | NO_CLOSE, [0, PROVER_FEE + BUILDER_ON_PROVER + BOND, SEAT_FEE, BUILDER_ON_SEAT]),
    ] {
        let req = w.create(&Terms { limits, ..w.batch_terms(nonce, 4) }).unwrap();
        let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, nonce as u8, cut);
        w.serve_and_open(&p, &req, &s);
        let d = w.data(&req);
        assert_eq!((d[rq::OVER], w.state(&req), result_code(&d)), (u8::from(limits.0 != 0), state, code), "limits {limits:?}");
        if state == rq::UNANSWERED {
            assert_eq!((d[rq::RESPONSES], d[rq::RESULT_RESPONSE]), (2, 2));
            assert_eq!((w.response(&req, 0).unwrap().1, w.response(&req, 1).unwrap().1), (b"40".to_vec(), b"41".to_vec()));
            assert_eq!(w.response(&req, 2), None);
        }
        assert_eq!(w.settle_books(&req, &a, &pk), paid, "limits {limits:?}");
    }
}

/// P11: a prover pads a response that fit with a record of its own to fake a crossing. `Commit`
/// takes it (the records cross the limit at their last), and `Open` refuses the forged record's
/// tag: FAULTED under the check, the bond to the requester; NO_ANSWER without it, nobody paid. The
/// control: the honest stream within the limit, FULFILLED.
#[test]
fn a_forged_crossing_record_is_faulted() {
    use pqtlsn_wire::check::BAD_TAG;
    let mut w = World::new(1);
    let (a, p) = (w.seat(0), w.provers[0].insecure_clone());
    let pk = p.pubkey();
    let honest = |s: &[u8; 32]| records(s, &http("{\"data\":{\"price\":42}}"), 1 << 14, true);
    let forged = |s: &[u8; 32]| {
        let mut r = records(s, &http("{\"data\":{\"price\":42}}"), 1 << 14, false);
        let mut fake = seal(&[0xee; 32], 1, &[7; 40], 23);
        fake[10] ^= 1;
        r.push(fake.clone());
        r.push(fake);
        r
    };
    let req = w.create(&Terms { limits: (2, 0), check: CHECKED_CLOSE, ..w.terms(430) }).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 43, honest);
    w.serve_and_open(&p, &req, &s);
    assert_eq!((w.data(&req)[rq::OVER], w.state(&req)), (0, rq::FULFILLED), "the honest stream is within the limit");

    let req = w.create(&Terms { limits: (2, 0), check: CHECKED_CLOSE, ..w.terms(431) }).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 44, forged);
    w.serve_and_open(&p, &req, &s);
    let d = w.data(&req);
    assert_eq!((d[rq::OVER], w.state(&req), result_code(&d)), (1, rq::FAULTED, 1 << 8 | BAD_TAG));
    assert_eq!(w.settle_books(&req, &a, &pk), [0, PROVER_FEE + BUILDER_ON_PROVER + BOND, SEAT_FEE, BUILDER_ON_SEAT]);

    let req = w.create(&Terms { limits: (2, 0), check: 0, ..w.terms(432) }).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 45, forged);
    w.serve(0, &p, &req, &s, false).unwrap();
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    w.open(&req);
    assert_eq!((w.state(&req), result_code(&w.data(&req))), (rq::NO_ANSWER, 0x100 | 1));
    assert_eq!(w.settle_books(&req, &a, &pk), [0, ESCROWED, 0, 0], "unchecked: nobody paid");
}

/// P12: records past the one that crosses the limit are refused at `Commit` (`BUFFER`), and move
/// nothing; the same records through the crossing one are taken (the control).
#[test]
fn a_commit_past_the_crossing_record_is_refused() {
    let mut w = World::new(1);
    let (a, p) = (w.seat(0), w.provers[0].insecure_clone());
    let pk = p.pubkey();
    let response = http(&body_of(400));
    let req = w.create(&Terms { limits: (2, 0), check: CHECKED_CLOSE, ..w.terms(440) }).unwrap();
    let past = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 46, |s| records(s, &response, 150, true));
    assert!(past.records.len() > 4 * 150, "four records and the close");
    let e = w.endorse(0, &req, &past);
    w.upload(&p, &req, &e, &past.records).unwrap();
    assert_eq!(code(w.commit(&p, &req, &a, &past, true)), err::BUFFER, "past the crossing record");
    assert_eq!(w.state(&req), rq::OPEN);
    let at = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 46, |s| records(s, &response, 150, true)[..3].to_vec());
    let e = w.endorse(0, &req, &at);
    w.close_buffer(&req, &pk, Some(&p)).unwrap();
    w.upload(&p, &req, &e, &at.records).unwrap();
    w.commit(&p, &req, &a, &at, true).unwrap();
    assert_eq!((w.state(&req), w.data(&req)[rq::OVER]), (rq::COMMITTED, 1));
}

/// N7: a server cuts its response into tiny records. The record limit is crossed at record
/// `limit`: the prover commits `limit + 1` records, OVER_LIMIT; one record more is refused. The
/// byte limit the same way: through the record that crosses it, and not one past.
#[test]
fn a_response_in_tiny_records_stops_at_the_record_limit() {
    let mut w = World::new(1);
    let (a, p) = (w.seat(0), w.provers[0].insecure_clone());
    let pk = p.pubkey();
    let response = http(&body_of(300));
    let response = &response;
    let tiny = |n: usize| move |s: &[u8; 32]| records(s, response, 16, false)[..n].to_vec();
    let req = w.create(&Terms { limits: (5, 0), check: CHECKED_CLOSE, ..w.terms(450) }).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 47, tiny(7));
    let e = w.endorse(0, &req, &s);
    w.upload(&p, &req, &e, &s.records).unwrap();
    assert_eq!(code(w.commit(&p, &req, &a, &s, true)), err::BUFFER, "seven records against a limit of five");
    w.close_buffer(&req, &pk, Some(&p)).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 47, tiny(6));
    w.serve_and_open(&p, &req, &s);
    let d = w.data(&req);
    assert_eq!((d[rq::OVER], w.state(&req), result_code(&d), d[rq::RESPONSES]), (1, rq::UNANSWERED, rq::OVER_LIMIT, 0));
    // A byte limit of 100: records of 16 plaintext bytes are 38 framed, so the third crosses.
    let req = w.create(&Terms { limits: (0, 100), check: CHECKED_CLOSE, ..w.terms(451) }).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 48, tiny(4));
    let e = w.endorse(0, &req, &s);
    w.upload(&p, &req, &e, &s.records).unwrap();
    assert_eq!(code(w.commit(&p, &req, &a, &s, true)), err::BUFFER, "a record past the one that crossed the bytes");
    w.close_buffer(&req, &pk, Some(&p)).unwrap();
    let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 48, tiny(3));
    w.serve_and_open(&p, &req, &s);
    assert_eq!((w.state(&req), result_code(&w.data(&req))), (rq::UNANSWERED, rq::OVER_LIMIT));
}

/// `CreateRequest` of a batch: the list in the template buffer, its count and digest; no HEAD in
/// any request; the results account, of the length the counts give; joint only; limits no larger
/// than the largest, 0 read as the largest. Each refusal against the control that is taken.
#[test]
fn a_batch_request_takes_its_list_its_limits_and_its_results_account() {
    const HEAD: &[u8] = b"HEAD /v1/price?symbol=B HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
    let mut w = World::new(1);
    let me = w.requester.insecure_clone();
    // A digest of another list (the requests reordered): refused.
    let t = w.batch_terms(460, 4);
    let req = request_address(&me.pubkey(), 460);
    w.upload_template(&req, &list_of(&[BATCH[1], BATCH[0], BATCH[2], BATCH[3]])).unwrap();
    w.make_results(&req, rq::results_len(4, 1)).unwrap();
    assert_eq!(code(w.create_only(&t)), err::TEMPLATE, "another order");
    // Three requests' list for four: refused.
    let req = request_address(&me.pubkey(), 461);
    let three = Terms { texts: BATCH[..3].to_vec(), ..w.batch_terms(461, 4) };
    w.upload_template(&req, &list_of(&three.texts)).unwrap();
    w.make_results(&req, rq::results_len(4, 1)).unwrap();
    let mut four = w.create_ix(&three);
    // The same terms with a request count of four, re-encoded by the wire crate's own encoder.
    let (mut terms, bumps) = ix::CreateRequest::parse(&four.data[1..]).unwrap();
    assert_eq!(terms.n_requests, 3);
    terms.n_requests = 4;
    let mut data = vec![0; terms.len()];
    assert_eq!(terms.encode(bumps, &mut data), Some(data.len()));
    four.data = data;
    assert_eq!(code(w.send(&[four], &[&me])), err::TEMPLATE, "a list of three for a request of four");
    // A HEAD among them: refused.
    assert_eq!(code(w.create(&Terms { texts: vec![BATCH[0], HEAD, BATCH[3]], ..w.batch_terms(462, 3) })), err::TEMPLATE);
    // The results account of the wrong length: refused.
    let req = request_address(&me.pubkey(), 463);
    let t = w.batch_terms(463, 4);
    w.upload_template(&req, &list_of(&t.texts)).unwrap();
    w.make_results(&req, rq::results_len(4, 1) - 1).unwrap();
    assert_eq!(code(w.create_only(&t)), err::BUFFER, "a results account one byte short");
    // The policy bytes follow the mode with nothing between: terms with a shape byte after the
    // mode (2, the retired prover-held tail) are not a `CreateRequest`, and nothing is created:
    // the same terms are then taken at the same address.
    let t = Terms { mode: rq::MODE_SELF, engines: Engines::default_for(Mode::SelfProving) as u8, ..w.batch_terms(464, 2) };
    let req = request_address(&me.pubkey(), 464);
    w.make_results(&req, rq::results_len(2, 1)).unwrap();
    let mut tail = w.create_ix(&t);
    assert_eq!(tail.data[1 + 2 + 32..1 + 2 + 32 + 2], [rq::MODE_SELF, rq::PAY_ON_ANSWER]);
    tail.data.insert(1 + 2 + 32 + 1, 2);
    assert!(w.send(&[tail], &[&me]).is_err(), "a shape byte after the mode");
    assert!(w.data(&req).is_empty(), "no request account");
    w.create_only(&t).unwrap();
    // Limits past the largest: refused, as instruction data.
    for limits in [(rq::LARGEST_RECORDS + 1, 0), (0, rq::MAX_BUFFER + 1)] {
        let f = w.create(&Terms { limits, ..w.batch_terms(465, 2) }).unwrap_err();
        assert_eq!(f.instruction(), Some(&InstructionError::InvalidInstructionData), "{limits:?}");
    }
    // The control: taken, the count, the limits (0 the largest) and the list stored.
    let req = w.create(&Terms { limits: (70, 0), ..w.batch_terms(466, 4) }).unwrap();
    let d = w.data(&req);
    let at = |o: usize, n: usize| d[o..o + n].to_vec();
    assert_eq!(
        (d[rq::N_REQUESTS], at(rq::MAX_RESPONSE_RECORDS, 2), at(rq::MAX_RESPONSE_BYTES, 4)),
        (4, 70u16.to_le_bytes().to_vec(), rq::MAX_BUFFER.to_le_bytes().to_vec())
    );
    assert_eq!(d.len(), pqtlsn_sol_program::tail::len(1, 4));
    let list = list_of(&BATCH);
    assert_eq!(rq::request_template(&Keccak256, &req.to_bytes(), &d, &w.data(&template_address(&me.pubkey(), &req))), Some(&list[..]));
    assert_eq!(w.data(&results_address(&me.pubkey(), &req))[..32], req.to_bytes(), "the results account names its request");
}

/// What a batch costs on the chain (`BATCH_BUILD_2026-12-12.md` §4): the request and results
/// accounts of a 4- and a 22-response request of five queries, their `CreateRequest`, and the
/// `Open`s of the 22 responses (each about 2.5 kB in three records, as crates.io answers) against
/// one response of the same shape: compute units a transaction and a byte.
#[test]
fn batch_sizes_and_compute_units() {
    let mut w = World::new(1);
    let (a, p) = (w.seat(0), w.provers[0].insecure_clone());
    let pk = p.pubkey();
    let me = w.requester.insecure_clone();
    let texts: Vec<&'static [u8]> = (0..22)
        .map(|i| &*Box::leak(format!("GET /api/v1/crates/c{i}/1.0.{i} HTTP/1.1\r\nHost: api.example.com\r\n\r\n").into_bytes().into_boxed_slice()))
        .collect();
    for (nonce, n) in [(470u64, 1usize), (471, 4), (472, 22)] {
        let t = Terms { texts: texts[..n].to_vec(), queries: 5, ..w.batch_terms(nonce, 4) };
        let req = request_address(&me.pubkey(), nonce);
        w.upload_template(&req, &list_of(&t.texts)).unwrap();
        if n > 1 {
            w.make_results(&req, rq::results_len(n, 5)).unwrap();
        }
        let cu = w.send(&[w.create_ix(&t)], &[&me]).unwrap();
        let (rlen, xlen) = (w.data(&req).len(), w.data(&results_address(&me.pubkey(), &req)).len());
        eprintln!("{n} requests, 5 queries: request account {rlen} B, results account {xlen} B, CreateRequest {cu} CU");
        assert_eq!((rlen, xlen), (pqtlsn_sol_program::tail::len(5, n), rq::results_len(n, 5)));
        assert!(rlen <= 10_240, "a program creates at most 10 KiB in one instruction");
    }
    // The 22 responses, and one, opened in transactions of `open_budget(5)` bytes.
    let one = |i: usize| {
        let body = format!("{{\"meta\":\"{}\",\"data\":{{\"price\":{}}}}}", "x".repeat(2_300), 40 + i);
        http(&body)
    };
    for (req, n) in [(request_address(&me.pubkey(), 470), 1), (request_address(&me.pubkey(), 472), 22)] {
        let parts: Vec<Vec<u8>> = (0..n).map(one).collect();
        let third = parts[0].len().div_ceil(3);
        let s = w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 47 + n as u8, |s| each_in_records(s, &parts, third, true));
        let commit = w.serve(0, &p, &req, &s, true).unwrap();
        w.release(&req, &a, &s.masked(), &s.token).unwrap();
        let (mut txs, mut total) = (Vec::new(), 0u64);
        while w.state(&req) == rq::RELEASED {
            let cu = w.send(&[w.open_ix(&req, ix::open_budget(rq::SUITE_CHACHA20_POLY1305, 5))], &[]).unwrap();
            txs.push(cu);
            total += cu;
        }
        assert_eq!((w.state(&req), w.data(&req)[rq::RESPONSES] as usize), (rq::FULFILLED, n));
        for i in [0, n - 1] {
            assert_eq!(w.response(&req, i).unwrap().1, format!("{}", 40 + i).into_bytes());
        }
        eprintln!(
            "{n} responses, {} B of records in {} records: Commit {commit} CU; {} Opens of {} B, {:?} CU, {} CU a byte",
            s.records.len(),
            pqtlsn_wire::records::tile(&s.records).unwrap(),
            txs.len(),
            ix::open_budget(rq::SUITE_CHACHA20_POLY1305, 5),
            txs,
            total / s.records.len() as u64
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Sealed answers: the prover never posts its pad. It seals it to the request's recipient at
// `Commit`, the seat's release is checked against the statement's commitment to its masked
// secret, and the request concludes SEALED without the program reading the response.

/// `s` as a sealed session's: the same session, its statement of kind 4 naming
/// `Keccak-256("pqtlsn/masked" || masked)` in the pad commitment's place (the application stage's
/// output under sealed release; `crates/pqtlsn-mpc/tests/sealed.rs` runs the real one).
fn sealed(s: Session) -> Session {
    let Statement::Shared(sh) = Statement::from_bytes(&s.statement).unwrap() else { unreachable!("a shared statement") };
    let st = Statement::Shared(Shared { release: Release::Sealed { masked_commit: digest::masked_commitment(&Keccak256, &s.masked()) }, ..sh });
    Session { statement: st.to_bytes().to_vec(), ..s }
}

/// A recipient: an ordinary Solana key pair, its Ed25519 public key named in the request.
fn recipient(tag: u8) -> Keypair {
    Keypair::new_from_array([tag; 32])
}

/// Its Ed25519 seed, from which it opens a box sealed to it.
fn seed_of(k: &Keypair) -> [u8; 32] {
    k.to_bytes()[..32].try_into().unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

impl World {
    /// A self-proving request sealed to `to`, by the world's requester.
    fn sealed_terms(&self, nonce: u64, to: &Keypair) -> Terms {
        Terms {
            mode: rq::MODE_SELF,
            engines: Engines::default_for(Mode::SelfProving) as u8,
            answer: rq::ANSWER_SEALED,
            recipient: to.pubkey().to_bytes(),
            ..self.terms(nonce)
        }
    }

    /// `pad` sealed to `req`'s recipient for the statement of `s`, as a sealed `Commit` carries it.
    fn seal_pad(&self, req: &Address, s: &Session, pad: &[u8; 32]) -> [u8; rq::SEALED_PAD_LEN] {
        let d = self.data(req);
        let instance = u64::from_le_bytes(d[rq::CREATED_SLOT..rq::CREATED_SLOT + 8].try_into().unwrap());
        let to: [u8; 32] = d[rq::RECIPIENT..rq::RECIPIENT + 32].try_into().unwrap();
        pqtlsn_sol_seat::chain::seal_pad(&PROGRAM.to_bytes(), &req.to_bytes(), instance, &to, &s.digest(), pad).expect("a recipient with a secret")
    }

    /// The sealed `Commit` of `s` by `p` with seat account `seat`, carrying `sealed_pad`.
    fn commit_sealed_ix(&self, p: &Address, req: &Address, seat: &Address, s: &Session, sealed_pad: &[u8; rq::SEALED_PAD_LEN]) -> Instruction {
        let mut data = vec![0u8; ix::COMMIT_SEALED_LEN];
        ix::commit_sealed(&mut data, &s.statement, sealed_pad).unwrap();
        let record = pda(&[wa::ATTEST_SEED, seat.as_ref()]);
        let accounts = vec![AccountMeta::new_readonly(*p, true), wm(*req), wm(*seat), rm(record), wm(buffer_address(p, req))];
        Instruction { program_id: PROGRAM, accounts, data }
    }

    /// `p`'s whole sealed commitment of `s` (its own pad sealed to the recipient), endorsed by seat
    /// `i`: upload, then `Commit`; the instruction's data and its compute units.
    fn serve_sealed(&mut self, i: usize, p: &Keypair, req: &Address, s: &Session) -> Result<(Vec<u8>, u64), Fail> {
        let e = self.endorse(i, req, s);
        self.upload(p, req, &e, &s.records)?;
        let boxed = self.seal_pad(req, s, &s.pad);
        let ixn = self.commit_sealed_ix(&p.pubkey(), req, &self.seat(i), s, &boxed);
        let data = ixn.data.clone();
        let cu = self.send(&[ixn], &[p])?;
        Ok((data, cu))
    }
}

/// Lifecycle rows "sealed: commit, release, settle" and "recipient unseals": a sealed self request
/// is committed with no pad and its pad sealed to the recipient, the seat's release concludes it
/// SEALED, `Open` has nothing to open, `Settle` pays the seat at once; the recipient's key opens
/// the box, the pad xor the released masked secret opens the SATS commitment and the committed
/// records under it, and no other key opens the box. The pad is in no account and in no
/// instruction's data.
#[test]
fn a_sealed_self_request_concludes_sealed_and_opens_for_its_recipient_alone() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let to = recipient(0x51);
    let me = w.requester.insecure_clone();
    let req = w.create(&w.sealed_terms(800, &to)).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::ANSWER], &d[rq::RECIPIENT..rq::RECIPIENT + 32]), (rq::ANSWER_SEALED, &to.pubkey().to_bytes()[..]));
    let s = sealed(w.honest(&req, &me.pubkey(), &a, 80, true));
    let (commit_data, commit_cu) = w.serve_sealed(0, &me, &req, &s).unwrap();
    let d = w.data(&req);
    assert_eq!(w.state(&req), rq::COMMITTED);
    assert_eq!(d[rq::MASKED_COMMIT..rq::MASKED_COMMIT + 32], digest::masked_commitment(&Keccak256, &s.masked()));
    assert_eq!(d[rq::PAD..rq::PAD + 32], [0; 32], "no pad is posted");
    // The seat releases: checked against the masked commitment, concluded SEALED, logged.
    let release_cu = w.release(&req, &a, &s.masked(), &s.token).unwrap();
    eprintln!("sealed: Commit {commit_cu} CU ({} B of data), Release {release_cu} CU", commit_data.len());
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], &d[rq::MASKED..rq::MASKED + 32]), (rq::SEALED, &s.masked()[..]));
    assert!(events(&w.logs).iter().any(|e| e.starts_with(account::event::REQUEST_TAG)), "the conclusion is logged");
    assert_eq!(account::answer(&d), None, "no consumer reads an answer from a sealed request");
    // Nothing to open.
    let open = w.open_ix(&req, 1_000);
    assert_eq!(code(w.send(&[open], &[])), err::WRONG_STATE);
    // Settled at once: the seat is paid for a release the program verified; nothing else is owed.
    // `books` order: the prover (here the requester), the requester, the seat's owner, the
    // builders. A self request escrows the seat fee and its share only.
    let paid = w.settle_books(&req, &a, &me.pubkey());
    assert_eq!(paid, vec![0, 0, SEAT_FEE, BUILDER_ON_SEAT]);
    // The recipient unseals, from the account alone and the buffer's records.
    let d = w.data(&req);
    let instance = u64::from_le_bytes(d[rq::CREATED_SLOT..rq::CREATED_SLOT + 8].try_into().unwrap());
    let digest_of: [u8; 32] = d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32].try_into().unwrap();
    let boxed = &d[rq::SEALED_PAD..rq::SEALED_PAD + rq::SEALED_PAD_LEN];
    let open_with =
        |k: &Keypair| pqtlsn_sol_seat::chain::open_sealed_pad(&PROGRAM.to_bytes(), &req.to_bytes(), instance, &seed_of(k), &digest_of, boxed);
    let pad = open_with(&to).expect("the recipient opens the box");
    assert_eq!(pad, s.pad);
    for other in [&recipient(0x52), &me, &w.payer.insecure_clone()] {
        assert_eq!(open_with(other), None, "only the recipient opens the box");
    }
    let masked: [u8; 32] = d[rq::MASKED..rq::MASKED + 32].try_into().unwrap();
    let sats_commit: [u8; 32] = d[rq::SATS_COMMIT..rq::SATS_COMMIT + 32].try_into().unwrap();
    let secret = release::open(&Keccak256, &masked, &pad, &sats_commit).expect("masked xor pad opens the SATS commitment");
    let buffer = w.data(&buffer_address(&me.pubkey(), &req));
    let records = &buffer[rq::BUFFER_RECORDS..];
    assert_eq!(Keccak256.hash(records), d[rq::RESP_COMMIT..rq::RESP_COMMIT + 32], "the records are the committed ones");
    let (key, iv) = tls13::traffic_keys(HashAlg::Sha256, &secret, 32);
    let first = &records[..5 + usize::from(u16::from_be_bytes([records[3], records[4]]))];
    let inner = aead::chacha20_poly1305_open(&key.try_into().unwrap(), &tls13::record_nonce(&iv, 0), &first[..5], &first[5..])
        .expect("the record's tag verifies");
    assert_eq!(&inner[..inner.len() - 1], &http("{\"data\":{\"price\":42}}")[..]);
    // The response is not recoverable from chain data alone: the pad is in no account, nor in the
    // `Commit` the prover sent; the masked secret alone is not the secret.
    for (what, bytes) in [("request", d.as_slice()), ("buffer", buffer.as_slice()), ("commit", commit_data.as_slice())] {
        assert!(!contains(bytes, &s.pad), "the pad is in the {what}");
        assert!(!contains(bytes, &s.sats), "SATS_0 is in the {what}");
    }
    assert!(release::open(&Keccak256, &masked, &[0; 32], &sats_commit).is_none());
}

/// Lifecycle row "the seat releases a wrong masked secret": refused against the masked commitment
/// (`SATS`), the request still committed; a wrong token is refused too (`LOCK`); the honest
/// release lands.
#[test]
fn a_sealed_release_of_another_masked_secret_is_refused_against_the_masked_commitment() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let me = w.requester.insecure_clone();
    let req = w.create(&w.sealed_terms(810, &recipient(0x53))).unwrap();
    let s = sealed(w.honest(&req, &me.pubkey(), &a, 81, true));
    w.serve_sealed(0, &me, &req, &s).unwrap();
    let mut wrong = s.masked();
    wrong[0] ^= 1;
    assert_eq!(code(w.release(&req, &a, &wrong, &s.token)), err::SATS);
    // The posted-pad rule cannot rescue it: the request has no pad to xor with.
    assert_eq!(code(w.release(&req, &a, &s.sats, &s.token)), err::SATS, "the bare secret is not the masked one");
    assert_eq!(code(w.release(&req, &a, &s.masked(), &[0; 32])), err::LOCK);
    assert_eq!(w.state(&req), rq::COMMITTED);
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    assert_eq!(w.state(&req), rq::SEALED);
}

/// Lifecycle row "the prover seals a wrong pad": the program cannot see inside the box, so the
/// commitment lands and the seat's release concludes it; the recipient's check catches it: the box
/// opens, and its pad xor the masked secret (which opened the masked commitment the seat endorsed)
/// does not open the SATS commitment. The evidence is on-chain: the statement digest, the masked
/// commitment, the SATS commitment and the box.
#[test]
fn a_wrong_sealed_pad_lands_and_its_recipient_detects_it_against_the_commitments() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let to = recipient(0x54);
    let me = w.requester.insecure_clone();
    let req = w.create(&w.sealed_terms(820, &to)).unwrap();
    let s = sealed(w.honest(&req, &me.pubkey(), &a, 82, true));
    let e = w.endorse(0, &req, &s);
    w.upload(&me, &req, &e, &s.records).unwrap();
    let mut other = s.pad;
    other[7] ^= 0x10;
    let boxed = w.seal_pad(&req, &s, &other);
    let ixn = w.commit_sealed_ix(&me.pubkey(), &req, &a, &s, &boxed);
    w.send(&[ixn], &[&me]).unwrap();
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::SEALED);
    let instance = u64::from_le_bytes(d[rq::CREATED_SLOT..rq::CREATED_SLOT + 8].try_into().unwrap());
    let pad = pqtlsn_sol_seat::chain::open_sealed_pad(
        &PROGRAM.to_bytes(),
        &req.to_bytes(),
        instance,
        &seed_of(&to),
        &d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32].try_into().unwrap(),
        &d[rq::SEALED_PAD..rq::SEALED_PAD + rq::SEALED_PAD_LEN],
    )
    .expect("the box is the recipient's");
    let masked: [u8; 32] = d[rq::MASKED..rq::MASKED + 32].try_into().unwrap();
    assert_eq!(digest::masked_commitment(&Keccak256, &masked), d[rq::MASKED_COMMIT..rq::MASKED_COMMIT + 32], "the masked secret is the session's");
    assert_eq!(
        release::open(&Keccak256, &masked, &pad, &d[rq::SATS_COMMIT..rq::SATS_COMMIT + 32].try_into().unwrap()),
        None,
        "the sealed pad is not"
    );
}

/// Lifecycle rows "a pool request asks for a sealed answer" and "the recipient fits the answer":
/// refused at `CreateRequest` (`MODE`: `policy::Rule::PoolSealed`; `POLICY`: a sealed request
/// naming no recipient, a public one naming one), nothing created or escrowed.
#[test]
fn a_sealed_pool_request_is_refused_and_a_recipient_must_fit_the_answer() {
    let mut w = World::new(1);
    let to = recipient(0x55);
    let pool = Terms { answer: rq::ANSWER_SEALED, recipient: to.pubkey().to_bytes(), ..w.terms(830) };
    assert_eq!(code(w.create(&pool)), err::MODE);
    assert_eq!(code(w.create_only(&Terms { recipient: [0; 32], ..w.sealed_terms(831, &to) })), err::POLICY);
    assert_eq!(code(w.create_only(&Terms { answer: rq::ANSWER_PUBLIC, ..w.sealed_terms(832, &to) })), err::POLICY);
    assert_eq!(code(w.create_only(&Terms { answer: 2, ..w.sealed_terms(833, &to) })), err::POLICY, "an answer byte with no meaning");
    for n in [830, 831, 832, 833] {
        let req = request_address(&w.requester.pubkey(), n);
        assert!(w.data(&req).is_empty() && w.data(&escrow_address(&req)).is_empty(), "nothing created for {n}");
    }
    w.create(&w.sealed_terms(834, &to)).unwrap();
}

/// Lifecycle row "the release order does not match the answer": a sealed request takes a sealed
/// statement only, and a public one a deferred statement only (`POLICY`, `AnswerRelease`); the
/// data of the other shape is not even read (`BAD`).
#[test]
fn a_sealed_request_commits_a_sealed_statement_and_a_public_one_a_deferred_one() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let me = w.requester.insecure_clone();
    let to = recipient(0x56);
    // A sealed request and a deferred statement, in the sealed data's shape.
    let req = w.create(&w.sealed_terms(840, &to)).unwrap();
    let s = w.honest(&req, &me.pubkey(), &a, 84, true);
    let e = w.endorse(0, &req, &s);
    w.upload(&me, &req, &e, &s.records).unwrap();
    let boxed = w.seal_pad(&req, &s, &s.pad);
    let ixn = w.commit_sealed_ix(&me.pubkey(), &req, &a, &s, &boxed);
    assert_eq!(code(w.send(&[ixn], &[&me])), err::POLICY);
    // The posted shape on a sealed request: the length is not a sealed `Commit`'s.
    let ixn = w.commit_ix(&me.pubkey(), &req, &a, &s, false);
    assert!(matches!(w.send(&[ixn], &[&me]).unwrap_err().instruction(), Some(InstructionError::InvalidInstructionData)));
    assert_eq!(w.state(&req), rq::OPEN);
    // A public self request and a sealed statement.
    let public = w.create(&Terms { mode: rq::MODE_SELF, engines: Engines::default_for(Mode::SelfProving) as u8, ..w.terms(841) }).unwrap();
    let s = sealed(w.honest(&public, &me.pubkey(), &a, 85, true));
    let e = w.endorse(0, &public, &s);
    w.upload(&me, &public, &e, &s.records).unwrap();
    let ixn = w.commit_ix(&me.pubkey(), &public, &a, &s, false);
    assert_eq!(code(w.send(&[ixn], &[&me])), err::POLICY);
    assert_eq!(w.state(&public), rq::OPEN);
}

/// Lifecycle row "reopen": a sealed commitment the seat never released reopens like any other: the
/// seat struck under the authenticated engine, every committed field zeroed, the masked commitment
/// and the sealed pad with them; the recipient and the answer stay; the next attempt commits.
#[test]
fn a_sealed_commitment_left_unreleased_reopens_with_its_sealed_fields_zeroed() {
    let mut w = World::new(2);
    let (a, b) = (w.seat(0), w.seat(1));
    let me = w.requester.insecure_clone();
    let to = recipient(0x57);
    let req = w.create(&Terms { seats: vec![a, b], deadline_in: 6_000, ..w.sealed_terms(850, &to) }).unwrap();
    let s = sealed(w.honest(&req, &me.pubkey(), &a, 86, true));
    w.serve_sealed(0, &me, &req, &s).unwrap();
    w.past_release_end(&req);
    w.reopen(&req, &me.pubkey()).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::OPEN);
    assert_eq!(d[rq::MASKED_COMMIT..rq::MASKED_COMMIT + 32], [0; 32]);
    assert!(d[rq::SEALED_PAD..rq::SEALED_PAD + rq::SEALED_PAD_LEN].iter().all(|x| *x == 0));
    assert_eq!((d[rq::ANSWER], &d[rq::RECIPIENT..rq::RECIPIENT + 32]), (rq::ANSWER_SEALED, &to.pubkey().to_bytes()[..]));
    assert!(rq::struck(&d, &a.to_bytes()));
    // The second attempt, through the other seat, from a fresh buffer.
    w.close_buffer(&req, &me.pubkey(), Some(&me)).unwrap();
    let s2 = sealed(w.honest(&req, &me.pubkey(), &b, 87, true));
    w.serve_sealed(1, &me, &req, &s2).unwrap();
    w.release(&req, &b, &s2.masked(), &s2.token).unwrap();
    assert_eq!(w.state(&req), rq::SEALED);
}

/// Review F10: a sealed batch. A sealed self request of two requests takes its results account at
/// `CreateRequest` (its head the request), commits one session's records with the pad sealed to
/// the recipient, and concludes SEALED at the release: nothing to open, the results account never
/// written, no response a consumer reads, the seat paid at once; the recipient opens both responses
/// from the committed records, and the results account closes with the request.
#[test]
fn a_sealed_batch_takes_its_results_account_and_concludes_sealed() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let to = recipient(0x59);
    let me = w.requester.insecure_clone();
    let req = w.create(&Terms { texts: BATCH[..2].to_vec(), ..w.sealed_terms(870, &to) }).unwrap();
    let results = results_address(&me.pubkey(), &req);
    let d = w.data(&req);
    assert_eq!((d[rq::N_REQUESTS], d[rq::ANSWER], d[rq::MODE]), (2, rq::ANSWER_SEALED, rq::MODE_SELF));
    assert_eq!(w.data(&results)[..rq::RESULTS_HEAD], req.to_bytes(), "CreateRequest took the results account");
    let stream = [priced(0), priced(1)].concat();
    let s = sealed(w.session(&req, &me.pubkey(), &a, ENGINE_AUTHENTICATED, 90, |s| records(s, &stream, 1 << 14, true)));
    w.serve_sealed(0, &me, &req, &s).unwrap();
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    assert_eq!(w.state(&req), rq::SEALED);
    assert_eq!(code(w.send(&[w.open_ix(&req, 1_000)], &[])), err::WRONG_STATE, "nothing to open");
    assert!(w.data(&results)[rq::RESULTS_HEAD..].iter().all(|x| *x == 0), "the program never reads a sealed response");
    assert_eq!((w.response(&req, 0), w.response(&req, 1)), (None, None), "no consumer reads a sealed answer");
    assert_eq!(w.settle_books(&req, &a, &me.pubkey()), vec![0, 0, SEAT_FEE, BUILDER_ON_SEAT]);
    // The recipient: the box, the secret, the records, both responses.
    let d = w.data(&req);
    let instance = u64::from_le_bytes(d[rq::CREATED_SLOT..rq::CREATED_SLOT + 8].try_into().unwrap());
    let pad = pqtlsn_sol_seat::chain::open_sealed_pad(
        &PROGRAM.to_bytes(),
        &req.to_bytes(),
        instance,
        &seed_of(&to),
        &d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32].try_into().unwrap(),
        &d[rq::SEALED_PAD..rq::SEALED_PAD + rq::SEALED_PAD_LEN],
    )
    .expect("the box is the recipient's");
    let masked: [u8; 32] = d[rq::MASKED..rq::MASKED + 32].try_into().unwrap();
    let secret = release::open(&Keccak256, &masked, &pad, &d[rq::SATS_COMMIT..rq::SATS_COMMIT + 32].try_into().unwrap()).unwrap();
    let records = w.data(&buffer_address(&me.pubkey(), &req))[rq::BUFFER_RECORDS..].to_vec();
    let (key, iv) = tls13::traffic_keys(HashAlg::Sha256, &secret, 32);
    let first = &records[..5 + usize::from(u16::from_be_bytes([records[3], records[4]]))];
    let inner = aead::chacha20_poly1305_open(&key.try_into().unwrap(), &tls13::record_nonce(&iv, 0), &first[..5], &first[5..]).unwrap();
    assert_eq!(&inner[..inner.len() - 1], &stream[..], "both responses");
    w.close_buffer(&req, &me.pubkey(), Some(&me)).unwrap();
    w.close_request(&req).unwrap();
    assert!(w.data(&results).is_empty() && w.data(&req).is_empty(), "the results account closes with the request");
}

/// A TLS 1.3 record under `suite` (`0x1301` AES-128-GCM, `0x1303` ChaCha20-Poly1305) of inner
/// plaintext `inner` (content, type, padding), sequence `seq`, under the server traffic secret
/// `secret` (`pqtlsn-crypto`'s key schedule and AEADs, not the program's).
fn seal_inner(suite: u16, secret: &[u8; 32], seq: u64, inner: &[u8]) -> Vec<u8> {
    let alg = if suite == 0x1301 { aead::AeadAlg::Aes128Gcm } else { aead::AeadAlg::ChaCha20Poly1305 };
    let (key, iv) = tls13::traffic_keys(HashAlg::Sha256, secret, alg.key_len());
    let header = tls13::record_aad(inner.len() + 16);
    let mut rec = header.to_vec();
    rec.extend(aead::seal(alg, &key, &tls13::record_nonce(&iv, seq), &header, inner));
    rec
}

/// `s` with its statement naming `suite` (a TLS code point): what a session under that suite signs.
fn under_suite(mut s: Session, suite: u16) -> Session {
    let Ok(Statement::Shared(mut sh)) = Statement::from_bytes(&s.statement) else { panic!("a shared statement") };
    sh.core.suite = suite;
    s.statement = Statement::Shared(sh).to_bytes().to_vec();
    s
}

/// `response` as application-data records under `sats` and `suite`, each padded with `padding`
/// zeros and holding as much of the response as the largest record allows.
fn records_in(suite: u16, sats: &[u8; 32], response: &[u8], padding: usize) -> Vec<Vec<u8>> {
    let size = pqtlsn_wire::records::MAX_PAYLOAD - 16 - 1 - padding;
    response
        .chunks(size)
        .enumerate()
        .map(|(i, c)| {
            let mut inner = c.to_vec();
            inner.push(23);
            inner.extend(std::iter::repeat_n(0u8, padding));
            seal_inner(suite, sats, i as u64, &inner)
        })
        .collect()
}

/// `TLS_AES_128_GCM_SHA256` on-chain, measured against `TLS_CHACHA20_POLY1305_SHA256` on the same
/// 16.5 kB response: the units of the `Open`s that opened a whole budget, at two budgets, give each
/// suite's units a byte (the slope) and a transaction's fixed part; at the budget the client asks
/// for the suite and query count (`ix::open_budget`) every transaction stays under the cap, and so
/// does a record of the largest size a commitment takes. Both suites reach the same answer.
#[test]
fn aes128_gcm_opens_within_the_cap_and_is_measured() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let me = w.requester.insecure_clone();
    let body = http(&body_of(16_500));
    let mut nonce = 640u64;
    let mut rows = Vec::new();
    let mut serve_under = |w: &mut World, suite: u16, n: usize, padding: usize| -> Address {
        nonce += 1;
        let req = w.create(&Terms { mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, queries: n, suite: suite as u8, ..w.terms(nonce) }).unwrap();
        let s = under_suite(w.session(&req, &me.pubkey(), &a, ENGINE_AUTHENTICATED, nonce as u8, |s| records_in(suite, s, &body, padding)), suite);
        w.serve(0, &me, &req, &s, false).unwrap();
        assert_eq!(w.data(&req)[rq::SUITE], suite as u8, "the declared suite, which Commit took the statement of");
        w.release(&req, &a, &s.masked(), &s.token).unwrap();
        req
    };
    for suite in [0x1303u16, 0x1301] {
        for n in [1usize, 8] {
            let mut at = Vec::new();
            for budget in [1024u32, 4096] {
                let req = serve_under(&mut w, suite, n, 0);
                let mut full = Vec::new();
                while w.state(&req) == rq::RELEASED {
                    let cu = w.send(&[w.open_ix(&req, budget)], &[]).unwrap();
                    if w.state(&req) == rq::RELEASED {
                        full.push(cu);
                    }
                    assert!(full.len() < 64);
                }
                assert_eq!(w.state(&req), rq::FULFILLED, "suite {suite:#x}, {n} queries, budget {budget}");
                full.sort_unstable();
                at.push((budget, full[full.len() / 2]));
            }
            let per_byte = (at[1].1 - at[0].1) as f64 / f64::from(at[1].0 - at[0].0);
            let fixed = at[0].1 as f64 - per_byte * f64::from(at[0].0);
            let budget = ix::open_budget(suite as u8, n);
            let mut most = Vec::new();
            for padding in [0, 239] {
                let req = serve_under(&mut w, suite, n, padding);
                let (mut txs, mut top) = (0, 0u64);
                while w.state(&req) == rq::RELEASED {
                    top = top.max(w.send(&[w.open_ix(&req, budget)], &[]).unwrap());
                    txs += 1;
                    assert!(txs < 64);
                }
                assert_eq!(w.state(&req), rq::FULFILLED);
                assert!(top <= 1_400_000, "suite {suite:#x}, {n} queries, padding {padding}: {top} CU at the client's budget {budget}");
                most.push((txs, top));
            }
            rows.push(format!(
                "suite {suite:#06x}, {n} queries: {per_byte:.1} CU a byte, {fixed:.0} CU a transaction (median full Opens {at:?}); at ix::open_budget = {budget} B: (Opens, most CU) {most:?} (whole records, the largest record)"
            ));
        }
    }
    eprintln!("{}", rows.join("\n"));
}

/// The early exit (`OpenState::open`): a 16.5 kB response whose value is in its first kB, read with
/// one and with eight queries under both suites, against the same bytes with the value at the end
/// (`body_of`: every byte read, as before the early exit). At the client's budget
/// (`ix::open_budget`) the value-first response takes fewer `Open`s and fewer units, every `Open`
/// stays under the 1.4M cap, and the value and outcome are the same as for the value-last one.
/// Then the units an only-authenticated byte costs: one `Open` of a value-first response of 8.5 kB
/// against one of 16.5 kB, the difference over the bytes between, which `ix::absorb_cu` must not be
/// below (the budget charges such a byte that much). Prints the table.
#[test]
fn an_early_value_opens_in_fewer_transactions_and_is_measured() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let me = w.requester.insecure_clone();
    // `data.price` first, then the filler: the value ends within the first 60 bytes of the body.
    let value_first = |n: usize| {
        let mut s = String::from("{\"data\":{\"symbol\":\"DREGG\",\"price\":0.0421},\"meta\":{\"note\":\"");
        while s.len() + 10 < n {
            s.push_str("filler ");
        }
        s.push_str("\"}}");
        http(&s)
    };
    let mut nonce = 690u64;
    let mut serve = |w: &mut World, suite: u16, n: usize, body: &[u8]| -> Address {
        nonce += 1;
        let req = w.create(&Terms { mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, queries: n, suite: suite as u8, ..w.terms(nonce) }).unwrap();
        let s = under_suite(w.session(&req, &me.pubkey(), &a, ENGINE_AUTHENTICATED, nonce as u8, |s| records_in(suite, s, body, 0)), suite);
        w.serve(0, &me, &req, &s, false).unwrap();
        w.release(&req, &a, &s.masked(), &s.token).unwrap();
        req
    };
    let mut rows = Vec::new();
    for suite in [0x1303u16, 0x1301] {
        for n in [1usize, 8] {
            let budget = ix::open_budget(suite as u8, n);
            let mut runs = Vec::new();
            for (what, body) in [("value last", http(&body_of(16_500))), ("value first", value_first(16_500))] {
                let req = serve(&mut w, suite, n, &body);
                let (mut txs, mut total, mut top) = (0usize, 0u64, 0u64);
                while w.state(&req) == rq::RELEASED {
                    let cu = w.send(&[w.open_ix(&req, budget)], &[]).unwrap();
                    (txs, total, top) = (txs + 1, total + cu, top.max(cu));
                    assert!(txs < 64);
                }
                let d = w.data(&req);
                assert_eq!(d[rq::STATE], rq::FULFILLED, "{what}, suite {suite:#x}, {n} queries");
                assert_eq!(&d[rq::RESULT_VALUE..rq::RESULT_VALUE + 6], b"0.0421");
                assert!(top <= 1_400_000, "{what}, suite {suite:#x}, {n} queries: {top} CU at the client's budget {budget}");
                // The value first: a first match; the value last: a value the query had only at
                // the body's last bytes (`}}`, skimmed), a first match too, with nothing skipped.
                assert_eq!(d[rq::FIRST_MATCH], 1, "{what}");
                runs.push((what, body.len(), txs, total, top));
            }
            assert!(runs[1].2 < runs[0].2 && runs[1].3 * 3 < runs[0].3, "suite {suite:#x}, {n} queries: the early exit saves: {runs:?}");
            // The units of an only-authenticated byte: one `Open` of each length, the value first.
            let mut one = |w: &mut World, len: usize| {
                let req = serve(w, suite, n, &value_first(len));
                let cu = w.send(&[w.open_ix(&req, u32::MAX)], &[]).unwrap();
                assert_eq!(w.state(&req), rq::FULFILLED, "one Open of a value-first response of {len} B concludes");
                cu
            };
            let (short, long) = (one(&mut w, 8_500), one(&mut w, 16_500));
            let absorb = (long - short) as f64 / 8_000.0;
            assert!(
                f64::from(ix::absorb_cu(suite as u8)) >= absorb,
                "suite {suite:#x}, {n} queries: {absorb:.1} CU an authenticated byte above ix::absorb_cu"
            );
            rows.push(format!(
                "suite {suite:#06x}, {n} queries, 16.5 kB at ix::open_budget = {budget} B: (case, bytes, Opens, CU in all, most CU) {runs:?}; an authenticated byte {absorb:.1} CU (one Open: 8.5 kB {short}, 16.5 kB {long})"
            ));
        }
    }
    eprintln!("{}", rows.join("\n"));
}

/// JSON bodies of about `n` bytes whose every byte the price query reads (its value at the end), by
/// kind: crates.io-shaped (a crate's metadata and versions: many small members, nesting three deep,
/// URLs and dates), deep (arrays nested 30 deep, again and again), escaped (strings of escapes,
/// read a byte at a time), members (many one-digit members), whitespace (a run of spaces, the
/// cheapest the tokenizer reads), and filler (`body_of`'s, the response the budget's constants were
/// measured on).
fn json_of(kind: &str, n: usize) -> String {
    let mut s = String::from("{");
    let mut i = 0usize;
    while s.len() + 120 < n {
        let m = match kind {
            "crates" => format!(
                "\"v{i}\":{{\"id\":{},\"crate\":\"serde\",\"num\":\"1.0.{i}\",\"dl_path\":\"/api/v1/crates/serde/1.0.{i}/download\",\"downloads\":{},\"yanked\":false,\"features\":{{\"std\":[\"alloc\"],\"derive\":[]}},\"published_by\":{{\"id\":3618,\"login\":\"dtolnay\"}},\"created_at\":\"2024-05-0{}T12:00:00Z\"}},",
                i * 1000 + 7,
                i * 31_337,
                i % 10
            ),
            "deep" => format!("\"d{i}\":{}{i}{},", "[".repeat(30), "]".repeat(30)),
            "escaped" => format!("\"e{i}\":\"{}\",", "\\n\\t\\\"\\\\\\u00e9\\/".repeat(6)),
            "members" => format!("\"m{i}\":{},", i % 10),
            "whitespace" => format!("\"w{i}\":{}0,", " ".repeat(100)),
            _ => format!("\"f{i}\":\"{}\",", "filler ".repeat(14)),
        };
        s.push_str(&m);
        i += 1;
    }
    s.push_str("\"data\":{\"price\":42}}");
    s
}

/// The `Open` budget the stock client picks by simulating (`pqtlsn_sol_seat::opening::pick`, the
/// program's constant only its first guess): the devnet red of 2026-12-12 (a four-request batch of
/// crates.io-shaped answers, ChaCha20-Poly1305, one query, whose every `Open` at `ix::open_budget`
/// ran out of units: its bytes cost more than the budget's measured response) opens to FULFILLED;
/// so do adversarial bodies (deep nesting, escapes, many small members) at one and eight queries,
/// single (16 kB) and as four responses, under both suites, every `Open` under the cap, in more and
/// smaller transactions where bytes cost more; and a cheap body (whitespace) opens in fewer
/// transactions than the constant cuts it into. At most `opening::MAX_SIMULATIONS` simulations an
/// `Open`. Prints each case's transactions, simulations and units a byte; and, for the devnet shape,
/// what the constant does.
#[test]
fn the_client_s_simulated_budget_opens_any_response_under_the_cap() {
    use pqtlsn_sol_seat::opening;
    let mut w = World::new(1);
    let a = w.seat(0);
    let me = w.requester.insecure_clone();
    let mut nonce = 720u64;
    let mut rows = Vec::new();
    // `Some(budget)`: every `Open` asks it; `None`: the client's search. (Opens, simulations, CU in
    // all, most CU, bytes), or the error of the first `Open` that failed.
    // `split`: plaintext bytes a record (0: as many as a record holds).
    let mut run = |w: &mut World,
                   suite: u16,
                   queries: usize,
                   batch: bool,
                   body: &dyn Fn(usize) -> Vec<u8>,
                   fixed: Option<u32>,
                   split: usize|
     -> Result<(usize, usize, u64, u64, usize), String> {
        nonce += 1;
        let texts = if batch { BATCH.to_vec() } else { vec![REQUEST_TEXT] };
        let req = w.create(&Terms { mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, queries, texts, suite: suite as u8, ..w.terms(nonce) }).unwrap();
        let stream: Vec<u8> = if batch { (0..4).flat_map(|_| body(3_000)).collect() } else { body(16_000) };
        let recs = |s: &[u8; 32]| {
            if split == 0 {
                return records_in(suite, s, &stream, 0);
            }
            stream
                .chunks(split)
                .enumerate()
                .map(|(i, c)| {
                    let mut inner = c.to_vec();
                    inner.push(23);
                    seal_inner(suite, s, i as u64, &inner)
                })
                .collect()
        };
        let s = under_suite(w.session(&req, &me.pubkey(), &a, ENGINE_AUTHENTICATED, nonce as u8, recs), suite);
        let bytes = s.records.len();
        w.serve(0, &me, &req, &s, false).unwrap();
        w.release(&req, &a, &s.masked(), &s.token).unwrap();
        let (mut txs, mut sims, mut total, mut top, mut memory) = (0usize, 0usize, 0u64, 0u64, None);
        while w.state(&req) == rq::RELEASED {
            let budget = match fixed {
                Some(b) => b,
                None => {
                    let model = ix::open_budget(suite as u8, queries);
                    let p = opening::pick(model, u32::MAX, memory, |b| {
                        sims += 1;
                        let ixn = w.open_ix(&req, b);
                        w.simulate(&[ixn])
                    })?;
                    memory = p.memory;
                    p.budget
                }
            };
            let cu = w.send(&[w.open_ix(&req, budget)], &[]).map_err(|f| format!("an Open of {budget} B: {:?}", f.err))?;
            (txs, total, top) = (txs + 1, total + cu, top.max(cu));
            assert!(txs < 200);
        }
        assert_eq!(w.state(&req), rq::FULFILLED, "suite {suite:#x}, {queries} queries, batch {batch}");
        assert!(sims <= txs * opening::MAX_SIMULATIONS);
        Ok((txs, sims, total, top, bytes))
    };
    let show = |r: &(usize, usize, u64, u64, usize)| {
        format!("{} Opens, {} simulations, most {} CU, {:.1} CU a byte", r.0, r.1, r.3, r.2 as f64 / r.4 as f64)
    };
    // The devnet shape, at the constant and by the search.
    let crates = |n: usize| http(&json_of("crates", n));
    let constant = run(&mut w, 0x1303, 1, true, &crates, Some(ix::open_budget(rq::SUITE_CHACHA20_POLY1305, 1)), 0);
    let searched = run(&mut w, 0x1303, 1, true, &crates, None, 0).unwrap();
    rows.push(format!("crates.io batch of 4, ChaCha20, 1 query: at the constant {:?}; searched: {}", constant.as_ref().map(show), show(&searched)));
    for kind in ["crates", "deep", "escaped", "members", "filler"] {
        for suite in [0x1303u16, 0x1301] {
            for queries in [1usize, 8] {
                for batch in [false, true] {
                    let body = |n: usize| http(&json_of(kind, n));
                    let r = run(&mut w, suite, queries, batch, &body, None, 0)
                        .unwrap_or_else(|e| panic!("{kind}, suite {suite:#x}, {queries} queries, batch {batch}: {e}"));
                    assert!(r.3 <= opening::TARGET_CU, "{kind}: {} CU above the target", r.3);
                    rows.push(format!("{kind}, suite {suite:#06x}, {queries} queries, {}: {}", if batch { "4 x 3 kB" } else { "16 kB" }, show(&r)));
                }
            }
        }
    }
    // Bodies against the constant: each opens by the search, and where the constant's budget also
    // opens it, the search takes no more transactions (fewer where the bytes are cheaper than the
    // constant's measured response).
    let mut fewer = Vec::new();
    for (kind, n) in [("whitespace", 15_000usize), ("filler", 15_000), ("crates", 15_000), ("deep", 15_000)] {
        let body = move |m: usize| http(&json_of(kind, m.min(n)));
        for queries in [1usize, 8] {
            let by_constant = run(&mut w, 0x1303, queries, false, &body, Some(ix::open_budget(rq::SUITE_CHACHA20_POLY1305, queries)), 0);
            let r = run(&mut w, 0x1303, queries, false, &body, None, 0).unwrap();
            rows.push(format!(
                "{kind}, ChaCha20, {queries} queries, 15 kB: searched {} against the constant's {:?}",
                show(&r),
                by_constant.as_ref().map(show)
            ));
            fewer.push((kind, queries, r.0, by_constant.map(|c| c.0)));
        }
    }
    eprintln!("{}", rows.join("\n"));
    for (kind, queries, searched, constant) in &fewer {
        if let Ok(c) = constant {
            assert!(searched <= c, "{kind}, {queries} queries: {searched} Opens searched against {c} at the constant");
        }
    }
    // A response cheaper than the constant prices it: 380 bytes in records of two bytes, whose
    // fixed cost the constant charges at 256 bytes of the budget each (`RECORD_COST`), more than it
    // costs: fewer transactions searched.
    let tiny = |_: usize| http(&format!("{{\"data\":{{\"price\":42}},\"pad\":\"{}\"}}", "x".repeat(200)));
    for suite in [0x1303u16, 0x1301] {
        let by_constant = run(&mut w, suite, 1, false, &tiny, Some(ix::open_budget(suite as u8, 1)), 2).unwrap();
        let r = run(&mut w, suite, 1, false, &tiny, None, 2).unwrap();
        eprintln!("records of 2 bytes, suite {suite:#06x}, 1 query: searched {} against the constant's {}", show(&r), show(&by_constant));
        assert!(r.0 < by_constant.0, "suite {suite:#x}: {} Opens searched against {} at the constant", r.0, by_constant.0);
    }
}

/// Review F10: the opener's per-record cost against the budget. A response cut into 1- and 2-byte
/// application-data records, as many as the record limit allows (256), read with eight queries,
/// under both suites: every `Open` at the client's budget (`ix::open_budget`) stays under the
/// 1.4M-unit cap, and the response is answered. `RECORD_COST` charges each record's fixed work to
/// the budget; this measures that it is enough. Prints the most units an `Open` took.
#[test]
fn many_tiny_records_at_eight_queries_open_within_the_cap() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let me = w.requester.insecure_clone();
    // 384 bytes: 128 records of 1 byte and 128 of 2, alternately.
    let mut pad = 0;
    let response = loop {
        let r = http(&format!("{{\"data\":{{\"price\":42}},\"pad\":\"{}\"}}", "x".repeat(pad)));
        if r.len() >= 384 {
            break r;
        }
        pad += 1;
    };
    assert_eq!(response.len(), 384);
    let mut rows = Vec::new();
    for (nonce, suite) in [(680u64, 0x1303u16), (681, 0x1301)] {
        let req = w.create(&Terms { mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, queries: 8, suite: suite as u8, ..w.terms(nonce) }).unwrap();
        let tiny = |sats: &[u8; 32]| {
            let (mut out, mut at) = (Vec::new(), 0);
            while at < response.len() {
                let n = 1 + out.len() % 2;
                let mut inner = response[at..at + n].to_vec();
                inner.push(23);
                out.push(seal_inner(suite, sats, out.len() as u64, &inner));
                at += n;
            }
            out
        };
        let s = under_suite(w.session(&req, &me.pubkey(), &a, ENGINE_AUTHENTICATED, nonce as u8, tiny), suite);
        let n_records = pqtlsn_wire::records::tile(&s.records).unwrap();
        assert_eq!(n_records, u32::from(rq::LARGEST_RECORDS), "as many records as the limit allows");
        w.serve(0, &me, &req, &s, false).unwrap();
        assert_eq!(w.data(&req)[rq::OVER], 0, "within the limit");
        w.release(&req, &a, &s.masked(), &s.token).unwrap();
        let budget = ix::open_budget(suite as u8, 8);
        let (mut txs, mut top) = (0, 0u64);
        while w.state(&req) == rq::RELEASED {
            top = top.max(w.send(&[w.open_ix(&req, budget)], &[]).unwrap());
            txs += 1;
            assert!(txs < 64);
        }
        assert_eq!(w.state(&req), rq::FULFILLED, "suite {suite:#x}");
        assert!(top <= 1_400_000, "suite {suite:#x}: {top} CU in one Open at the client's budget {budget}");
        rows.push(format!("suite {suite:#06x}: {n_records} records of 1-2 bytes, 8 queries, budget {budget} B: {txs} Opens, at most {top} CU"));
    }
    eprintln!("{}", rows.join("\n"));
}

/// What a record costs `Open` beyond its bytes, measured: the same response opened whole (one
/// record) and in records of 24 bytes of content, at the client's budget for the suite and query
/// count (`ix::open_budget`), each `Open`'s fixed part (the slope measurement's, above) taken out;
/// the difference over the records added is a record's units. Both suites, one and eight queries.
/// `ix::RECORD_COST` budget bytes at the suite's units a byte cover it, and the fee's opening rate
/// a byte covers it over a record's least bytes (`pqtlsn_sol_wire::fees::cost::OPEN_CU_PER_BYTE`). Measured on bb2
/// (2026-12-12), 1 and 55 records: ChaCha20-Poly1305 8,173 CU a record with one query and 8,443
/// with eight, AES-128-GCM 3,743 and 4,013.
#[test]
fn a_record_s_open_cost_is_measured() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let me = w.requester.insecure_clone();
    let body = http(&body_of(1_200));
    let mut nonce = 700u64;
    let mut rows = Vec::new();
    for (suite, fixed) in [(0x1303u16, 1_042u64), (0x1301, 2_870)] {
        for n in [1usize, 8] {
            let mut at = Vec::new();
            for size in [usize::MAX, 24] {
                nonce += 1;
                let req =
                    w.create(&Terms { mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, queries: n, suite: suite as u8, ..w.terms(nonce) }).unwrap();
                let s = under_suite(
                    w.session(&req, &me.pubkey(), &a, ENGINE_AUTHENTICATED, nonce as u8, |sats| {
                        body.chunks(size.min(body.len()))
                            .enumerate()
                            .map(|(i, c)| {
                                let mut inner = c.to_vec();
                                inner.push(23);
                                seal_inner(suite, sats, i as u64, &inner)
                            })
                            .collect()
                    }),
                    suite,
                );
                let records = u64::from(pqtlsn_wire::records::tile(&s.records).unwrap());
                w.serve(0, &me, &req, &s, false).unwrap();
                w.release(&req, &a, &s.masked(), &s.token).unwrap();
                let (mut txs, mut cu) = (0u64, 0u64);
                while w.state(&req) == rq::RELEASED {
                    cu += w.send(&[w.open_ix(&req, ix::open_budget(suite as u8, n))], &[]).unwrap();
                    txs += 1;
                    assert!(txs < 64);
                }
                assert_eq!(w.state(&req), rq::FULFILLED, "suite {suite:#x}, {n} queries, records of {size}");
                at.push((records, txs, cu - txs * fixed));
            }
            let per_record = (at[1].2 - at[0].2) / (at[1].0 - at[0].0);
            rows.push(format!("suite {suite:#06x}, {n} queries: {per_record} CU a record ((records, Opens, CU less each Open's fixed part) {at:?})"));
        }
    }
    eprintln!("{}", rows.join("\n"));
}

/// A pool request is committed under AES-128-GCM as under ChaCha20-Poly1305, checked or not (the
/// response check reads both suites, `table::Rule::CheckProfile`); no request under AES-256-GCM
/// (`ChainSuite`: `err::STATEMENT`): `Commit` checks the statement's suite as the seat checked the
/// session's at its hello. Under the check (tags and the close), an honest AES-128-GCM stream through
/// its `close_notify` is FULFILLED, both workers paid and the bond back; the same stream with one GHASH
/// tag bit flipped in its first record is the commit rule's BAD_TAG there, FAULTED, the prover fee
/// and the bond to the requester; unchecked, a pool request under AES-128-GCM is answered. The
/// control: a self-proving request under AES-128-GCM, answered; AES-256-GCM refused for it.
#[test]
fn commit_takes_aes_128_for_a_pool_request_and_refuses_aes_256_for_any() {
    use pqtlsn_wire::check::BAD_TAG;
    let mut w = World::new(1);
    let (a, p) = (w.seat(0), w.provers[0].insecure_clone());
    let pk = p.pubkey();
    let small = http("{\"data\":{\"price\":42}}");
    let closed = |s: &[u8; 32]| {
        let mut r = records_in(0x1301, s, &small, 0);
        r.push(seal_inner(0x1301, s, r.len() as u64, &[1, 0, 21]));
        r
    };
    let aes = rq::SUITE_AES_128_GCM;
    // A request declaring AES-128-GCM takes no statement under ChaCha20-Poly1305, and one declaring
    // ChaCha20-Poly1305 none under AES-128-GCM (`policy::Rule::DeclaredSuite`); the control below
    // commits the same statement under the suite its request declares.
    let wrong = w.create(&Terms { check: CHECKED_CLOSE, suite: aes, ..w.terms(659) }).unwrap();
    let s = w.session(&wrong, &pk, &a, ENGINE_AUTHENTICATED, 65, |s| records_in(0x1303, s, &small, 0));
    assert_eq!(code(w.serve(0, &p, &wrong, &s, false)), err::STATEMENT, "a ChaCha20-Poly1305 statement for a request declaring AES-128-GCM");
    let declared_chacha = w.create(&Terms { check: CHECKED_CLOSE, ..w.terms(658) }).unwrap();
    let s = under_suite(w.session(&declared_chacha, &pk, &a, ENGINE_AUTHENTICATED, 64, closed), 0x1301);
    assert_eq!(
        code(w.serve(0, &p, &declared_chacha, &s, false)),
        err::STATEMENT,
        "an AES-128-GCM statement for a request declaring ChaCha20-Poly1305"
    );
    let req = w.create(&Terms { check: CHECKED_CLOSE, suite: aes, ..w.terms(660) }).unwrap();
    assert_eq!(w.data(&req)[rq::SUITE], aes, "CreateRequest records the declared suite");
    let s = under_suite(w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 66, closed), 0x1301);
    w.serve_and_open(&p, &req, &s);
    assert_eq!(w.data(&req)[rq::SUITE], aes, "and Commit keeps it");
    assert_eq!((w.state(&req), result_code(&w.data(&req))), (rq::FULFILLED, 0), "a checked pool request under AES-128-GCM");
    assert_eq!(w.settle_books(&req, &a, &pk), [PROVER_FEE + BOND, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT]);
    let req = w.create(&Terms { check: CHECKED_CLOSE, suite: aes, ..w.terms(661) }).unwrap();
    let flipped = |s: &[u8; 32]| {
        let mut r = closed(s);
        let n = r[0].len();
        r[0][n - 1] ^= 0x80;
        r
    };
    let s = under_suite(w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 67, flipped), 0x1301);
    w.serve_and_open(&p, &req, &s);
    assert_eq!((w.state(&req), result_code(&w.data(&req))), (rq::FAULTED, BAD_TAG), "a committed record whose GHASH tag fails");
    assert_eq!(w.settle_books(&req, &a, &pk), [0, PROVER_FEE + BUILDER_ON_PROVER + BOND, SEAT_FEE, BUILDER_ON_SEAT]);
    let req = w.create(&Terms { suite: aes, ..w.terms(662) }).unwrap();
    let s = under_suite(w.session(&req, &pk, &a, ENGINE_AUTHENTICATED, 68, |s| records_in(0x1301, s, &small, 0)), 0x1301);
    w.serve(0, &p, &req, &s, false).unwrap();
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    w.open(&req);
    assert_eq!(w.state(&req), rq::FULFILLED, "an unchecked pool request under AES-128-GCM");
    let me = w.requester.insecure_clone();
    let req = w.create(&Terms { mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, suite: aes, ..w.terms(663) }).unwrap();
    let s = w.session(&req, &me.pubkey(), &a, ENGINE_AUTHENTICATED, 69, |s| records_in(0x1301, s, &small, 0));
    assert_eq!(code(w.serve(0, &me, &req, &under_suite(s.clone(), 0x1302), false)), err::STATEMENT, "AES-256-GCM, which the program does not open");
    assert_eq!(code(w.create(&Terms { suite: 0x02, ..w.terms(665) })), err::POLICY, "nor takes declared");
    let req = w.create(&Terms { mode: rq::MODE_SELF, engines: rq::ENGINES_ANY, suite: aes, ..w.terms(664) }).unwrap();
    let s = under_suite(w.session(&req, &me.pubkey(), &a, ENGINE_AUTHENTICATED, 70, |s| records_in(0x1301, s, &small, 0)), 0x1301);
    w.serve(0, &me, &req, &s, false).unwrap();
    w.release(&req, &a, &s.masked(), &s.token).unwrap();
    w.open(&req);
    assert_eq!(w.state(&req), rq::FULFILLED, "a self-proving request under AES-128-GCM");
}

/// Lifecycle row "settled, the recipient still reading": a sealed request settles at its release,
/// and its records are the recipient's only copy on-chain, so a stranger closes its buffer only
/// after the close grace past settlement (`TOO_EARLY` before), as it closes the request; the
/// buffer's maker closes it at once.
#[test]
fn a_sealed_requests_buffer_outlives_its_settlement_for_the_close_grace() {
    let mut w = World::new(1);
    let a = w.seat(0);
    let me = w.requester.insecure_clone();
    let to = recipient(0x58);
    let mut reqs = Vec::new();
    for (n, tag) in [(860, 88), (861, 89)] {
        let req = w.create(&w.sealed_terms(n, &to)).unwrap();
        let s = sealed(w.honest(&req, &me.pubkey(), &a, tag, true));
        w.serve_sealed(0, &me, &req, &s).unwrap();
        w.release(&req, &a, &s.masked(), &s.token).unwrap();
        w.settle(&req, &a, &me.pubkey()).unwrap();
        reqs.push(req);
    }
    // A stranger, before the grace has passed: refused, the records still there.
    assert_eq!(code(w.close_buffer(&reqs[0], &me.pubkey(), None)), err::TOO_EARLY);
    assert!(!w.data(&buffer_address(&me.pubkey(), &reqs[0])).is_empty());
    // The maker, at once.
    w.close_buffer(&reqs[1], &me.pubkey(), Some(&me)).unwrap();
    assert!(w.data(&buffer_address(&me.pubkey(), &reqs[1])).is_empty());
    // A stranger, once the grace has passed.
    let settled = w.slot_at(&reqs[0], rq::SETTLE_SLOT);
    w.warp(settled + rq::CLOSE_GRACE + 1);
    w.close_buffer(&reqs[0], &me.pubkey(), None).unwrap();
    assert!(w.data(&buffer_address(&me.pubkey(), &reqs[0])).is_empty());
}
