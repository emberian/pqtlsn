//! sol-pqtlsn end to end in LiteSVM: the program built for SBF v3 (`cargo-build-sbf --arch v3` in
//! `sol/program`, or `SOL_PQTLSN_SO`), a DREGG-shaped Token-2022 mint, a seat with a real Jorts
//! Everyday80 key, and canned sessions sealed with real ChaCha20-Poly1305.
//! Measures compute units and transaction bytes per instruction and per response size, and
//! refutes the program on the plan's attacks.

use litesvm::LiteSVM;
use pqtlsn_crypto::{jorts::JortsKey, keccak::Keccak256};
use pqtlsn_sol_client::{canned, dregg_mint, program_data, token, token_2022, writes, Ix, OPEN_BUDGET, V1_MAX, WRITE_BYTES, WRITE_BYTES_V1};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::digest;
use pqtlsn_sol_wire::release::SeatRelease;
use pqtlsn_sol_wire::statement::{Statement, ENGINE_ASYMMETRIC_SHARED};
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::path::PathBuf;
use std::sync::OnceLock;

const GENESIS: [u8; 32] = [7; 32];
const SERVER_NAME: &[u8] = b"api.example.com";
const SPKI: [u8; 32] = [0x5a; 32];
/// The request a pool prover reads from the account: `pqtlsn_tls::request::encode_template` of a
/// GET with no private bytes (big-endian length, the text, no private ranges).
fn template_bytes() -> Vec<u8> {
    let text = b"GET /v1/price?symbol=DREGG HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";
    [&(text.len() as u32).to_be_bytes()[..], text, &0u32.to_be_bytes()].concat()
}

/// Its digest, which the statement carries and the program recomputes.
fn template() -> [u8; 32] {
    digest::template_digest(&Keccak256, &template_bytes())
}

const PROVER_FEE: u64 = 1_000_000;
const SEAT_FEE: u64 = 100_000;
/// The builders' share of each fee (5%, floored), escrowed with it and paid only with it.
const BUILDER_ON_PROVER: u64 = rq::builder_share(PROVER_FEE);
const BUILDER_ON_SEAT: u64 = rq::builder_share(SEAT_FEE);
const _: () = assert!(BUILDER_ON_PROVER == 50_000 && BUILDER_ON_SEAT == 5_000);
/// What a pool request escrows at creation: the prover fee, the seat fee and the builders' share
/// of each.
const ESCROWED: u64 = PROVER_FEE + SEAT_FEE + BUILDER_ON_PROVER + BUILDER_ON_SEAT;
const DEADLINE_IN: u64 = 2_000;
const START_UNIX: i64 = 1_796_800_000;
const CLAIM_WINDOW: u64 = 300;
const SEAT_EXPIRY: u64 = 1_000_000;
/// The seats' link key as their accounts name it (Keccak-256 of an ML-DSA-87 key; no session
/// runs here, so no key is behind it).
const LINK_KEY: [u8; 32] = [0x1c; 32];

/// Lamports a transaction of `signatures` signatures costs its fee payer.
const fn tx_fee(signatures: u64) -> u64 {
    5_000 * signatures
}

/// The Jorts key of [`World::new`]'s seat.
fn seat_key() -> &'static JortsKey {
    static K: OnceLock<JortsKey> = OnceLock::new();
    K.get_or_init(|| JortsKey::generate([1; 32], [0x40; 20]))
}

/// Another Jorts key, for a second seat (another operator's) or a rotation.
fn other_key() -> &'static JortsKey {
    static K: OnceLock<JortsKey> = OnceLock::new();
    K.get_or_init(|| JortsKey::generate([2; 32], [0x41; 20]))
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
    /// The seat's owner: it created the seat and is paid its fees at `seat_token`.
    seat_owner: Keypair,
    seat: Address,
    seat_token: Address,
    /// The builders' associated token account, where `Settle` pays their share.
    builder_token: Address,
    server_id: [u8; 32],
    requester_token: Address,
    prover_token: Address,
    opener_token: Address,
    meter: Meter,
    last_logs: Vec<String>,
    /// Send v1 transactions (SIMD-0385, up to 4,096 B) instead of legacy ones.
    v1: bool,
    /// Encode `CreateRequest` as builds before the response check did (tag 42, no `check` byte),
    /// and `Seal` as builds before it named the response (the pad and salt only): for a program
    /// loaded from an earlier build.
    legacy_create: bool,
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
    /// The program built at `so` loaded (this tree's, or an earlier build upgraded in place later),
    /// accounts funded, no seat yet.
    fn bare_from(so: PathBuf) -> Self {
        let mut svm = LiteSVM::new();
        let program = Address::new_from_array([0x9d; 32]);
        svm.add_program_from_file(program, &so).unwrap_or_else(|e| panic!("load the SBF program {}: {e:?}", so.display()));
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
        let seat_owner = Keypair::new();
        for k in [&payer, &requester, &prover, &seat_owner] {
            svm.airdrop(&k.pubkey(), 10_000_000_000).unwrap();
        }
        let requester_token = token_acct(&mut svm, &requester.pubkey(), 100_000_000);
        let prover_token = token_acct(&mut svm, &prover.pubkey(), 100_000_000);
        let opener_token = token_acct(&mut svm, &payer.pubkey(), 100_000_000);
        let seat_token = token_acct(&mut svm, &seat_owner.pubkey(), 0);
        let builder_token = pqtlsn_sol_client::builder_token();
        let image = token::associated_account(&mint, &pqtlsn_sol_client::builder_owner(), 0);
        svm.set_account(builder_token, Account { lamports: 10_000_000, data: image, owner: token_2022(), executable: false, rent_epoch: 0 }).unwrap();
        let ix = Ix::new(program);
        let server_id = digest::server_id(&Keccak256, SERVER_NAME, &SPKI).unwrap();
        let seat = ix.pdas.seat(&seat_owner.pubkey(), &GENESIS, &seat_key().public_key(), SEAT_EXPIRY, &LINK_KEY);
        World {
            svm,
            program,
            ix,
            payer,
            requester,
            prover,
            seat_owner,
            seat,
            seat_token,
            builder_token,
            server_id,
            requester_token,
            prover_token,
            opener_token,
            meter: Meter::default(),
            last_logs: Vec::new(),
            v1: false,
            legacy_create: false,
        }
    }

    fn new() -> Self {
        Self::new_from(so_path())
    }

    /// [`World::new`] with the program built at `so`.
    fn new_from(so: PathBuf) -> Self {
        let mut w = Self::bare_from(so);
        let o = w.seat_owner.insecure_clone();
        w.send("create_seat", &[w.ix.create_seat(o.pubkey(), &GENESIS, &seat_key().public_key(), SEAT_EXPIRY, &LINK_KEY)], &[&o]).unwrap();
        w
    }

    /// [`World::new_from`] for a program built before the seat's link key (v11, 72b940e): its
    /// `CreateSeat` carries the 80 bytes without the link key hash, and the seat's address is the
    /// PDA of the `sol-pqtlsn/seat/v1` digest of them.
    fn new_legacy_from(so: PathBuf) -> Self {
        let mut w = Self::bare_from(so);
        let o = w.seat_owner.insecure_clone();
        let created = pqtlsn_sol_wire::account::seat::created(&GENESIS, &seat_key().public_key(), SEAT_EXPIRY, &LINK_KEY);
        let created = &created[..pqtlsn_sol_wire::account::seat::CREATE_LINK_KEY];
        let digest = pqtlsn_sol_wire::Keccak::hashv(&Keccak256, &[b"sol-pqtlsn/seat/v1", o.pubkey().as_ref(), created]);
        w.seat = Address::find_program_address(&[pqtlsn_sol_wire::account::SEAT_SEED, &digest], &w.program).0;
        let key = w.ix.pdas.key(&seat_key().public_key());
        let mut data = vec![pqtlsn_sol_wire::ix::CREATE_SEAT];
        data.extend_from_slice(created);
        let accounts = vec![
            AccountMeta::new(o.pubkey(), true),
            AccountMeta::new(w.seat, false),
            AccountMeta::new(key, false),
            AccountMeta::new_readonly(Address::default(), false),
        ];
        w.send("create_seat", &[Instruction { program_id: w.program, accounts, data }], &[&o]).unwrap();
        w
    }

    fn send(&mut self, label: &str, ixs: &[Instruction], extra: &[&Keypair]) -> Result<u64, String> {
        let payer = self.payer.insecure_clone();
        self.send_paid(label, ixs, &payer, extra)
    }

    /// [`World::send`] with `payer` paying the fee.
    fn send_paid(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let mut signers: Vec<&Keypair> = vec![payer];
        signers.extend_from_slice(extra);
        let tx: solana_transaction::versioned::VersionedTransaction = if self.v1 {
            pqtlsn_sol_client::v1_transaction(ixs, &signers, self.svm.latest_blockhash()).map_err(|e| format!("{label}: {e}"))?
        } else {
            let mut all = vec![ComputeBudgetInstruction::set_compute_unit_limit(1_400_000)];
            all.extend_from_slice(ixs);
            Transaction::new_signed_with_payer(&all, Some(&payer.pubkey()), &signers, self.svm.latest_blockhash()).into()
        };
        let bytes = wincode::serialize(&tx).unwrap().len();
        let most = if self.v1 { V1_MAX } else { 1232 };
        assert!(bytes <= most, "{label}: {bytes} B exceeds {most} B");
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

    /// [`World::send_v0`] with `payer` paying and signing instead of the world's payer.
    fn send_signed_v0(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair) -> Result<u64, String> {
        let saved = std::mem::replace(&mut self.payer, payer.insecure_clone());
        let r = self.send_v0(label, ixs);
        self.payer = saved;
        r
    }

    fn now(&self) -> (u64, i64) {
        let c: solana_clock::Clock = self.svm.get_sysvar();
        (c.slot, c.unix_timestamp)
    }

    /// The terms of a pool request (mode B) by the world's requester, its deadline `deadline_in`
    /// slots from now.
    fn pool_terms<'a>(
        &self,
        nonce: u64,
        query: &'a [u8],
        tpl: &'a [u8],
        deadline_in: u64,
        claim_window: u64,
    ) -> pqtlsn_sol_wire::ix::CreateRequest<'a> {
        pqtlsn_sol_wire::ix::CreateRequest {
            nonce,
            prover_fee: PROVER_FEE,
            seat_fee: SEAT_FEE,
            deadline_slot: self.now().0 + deadline_in,
            claim_window,
            mode: rq::MODE_POOL,
            shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
            disclosure: pqtlsn_sol_wire::account::request::DISCLOSE_FULL,
            prover_pay: rq::PAY_ON_ANSWER,
            check: 0,
            fact_policy: [0; pqtlsn_sol_wire::account::request::FACT_POLICY_LEN],
            prover: [0; 32],
            spki_sha256: SPKI,
            server_name: SERVER_NAME,
            template: template(),
            template_bytes: tpl,
            url: b"https://api.example.com/v1/price?symbol=DREGG",
            query,
        }
    }

    /// Create a request with `terms`, signed by the world's requester.
    fn create(&mut self, terms: &pqtlsn_sol_wire::ix::CreateRequest) -> Result<Address, String> {
        let r = self.requester.insecure_clone();
        let mut ix = self.ix.create_request(self.payer.pubkey(), r.pubkey(), self.requester_token, self.seat, terms);
        if self.legacy_create {
            assert_eq!(terms.check, 0, "an earlier build has no check");
            // Tag 42: the same fields without the `check` byte after `prover_pay`.
            ix.data[0] = 42;
            ix.data.remove(1 + 5 * 8 + 4);
        }
        self.send("create_request", &[ix], &[&r])?;
        Ok(self.ix.pdas.request(&r.pubkey(), terms.nonce))
    }

    /// A pool request claimed by the world's prover.
    fn create_request(&mut self, nonce: u64, query: &Query) -> Address {
        self.create_request_with(nonce, query, DEADLINE_IN, CLAIM_WINDOW)
    }

    /// A pool request claimed by the world's prover, with its deadline `deadline_in` slots from now
    /// and the given claim window.
    fn create_request_with(&mut self, nonce: u64, query: &Query, deadline_in: u64, claim_window: u64) -> Address {
        let (q, tpl) = (query.encode(), template_bytes());
        let req = self.create(&self.pool_terms(nonce, &q, &tpl, deadline_in, claim_window)).unwrap();
        let p = self.prover.insecure_clone();
        self.send("claim", &[self.ix.claim(p.pubkey(), req)], &[&p]).unwrap();
        req
    }

    /// A request whose requester is its own prover (mode A): no prover fee or claim window,
    /// and here no template bytes, only the digest.
    fn create_self(&mut self, nonce: u64, query: &Query) -> Result<Address, String> {
        let q = query.encode();
        let terms = pqtlsn_sol_wire::ix::CreateRequest {
            prover_fee: 0,
            claim_window: 0,
            mode: rq::MODE_SELF,
            shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
            disclosure: pqtlsn_sol_wire::account::request::DISCLOSE_FULL,
            fact_policy: [0; pqtlsn_sol_wire::account::request::FACT_POLICY_LEN],
            template_bytes: &[],
            ..self.pool_terms(nonce, &q, &[], DEADLINE_IN, 0)
        };
        self.create(&terms)
    }

    fn context(&self, req: Address) -> canned::Context {
        canned::Context {
            program_id: self.program.to_bytes(),
            genesis: GENESIS,
            request_account: req.to_bytes(),
            submitter: self.prover.pubkey().to_bytes(),
            server_id: self.server_id,
            template: template(),
            time_unix: self.now().1 as u64,
        }
    }

    fn commit(&mut self, req: Address, s: &canned::Session) -> Result<u64, String> {
        let p = self.prover.insecure_clone();
        self.commit_by(req, s, &p)
    }

    /// Commit (the statement, a buffer of the response's length), upload the response into the
    /// buffer and seal it with the pad (design D11).
    fn commit_by(&mut self, req: Address, s: &canned::Session, p: &Keypair) -> Result<u64, String> {
        let buf = s.buffer();
        let ix = self.ix.commit(p.pubkey(), req, self.seat, &s.statement.to_bytes(), buf.len() as u32);
        let cu = self.send("commit", &self.with_buffer(req, buf.len(), p, ix), &[p])?;
        self.upload(req, &buf, p)?;
        self.seal(req, s, p)?;
        Ok(cu)
    }

    /// The creation of `req`'s buffer for `len` response bytes, funded by `p` ([`Ix::create_buffer`]).
    fn create_buffer(&self, req: Address, len: usize, p: &Keypair) -> Vec<Instruction> {
        let rent = self.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + len);
        self.ix.create_buffer(p.pubkey(), req, len as u32, rent)
    }

    /// [`World::create_buffer`], then `commit`: one transaction.
    fn with_buffer(&self, req: Address, len: usize, p: &Keypair, commit: Instruction) -> Vec<Instruction> {
        let mut ixs = self.create_buffer(req, len, p);
        ixs.push(commit);
        ixs
    }

    /// The buffer `req` recorded at `Commit`.
    fn buffer_of(&self, req: Address) -> Address {
        Address::new_from_array(self.data(&req)[rq::BUFFER..rq::BUFFER + 32].try_into().unwrap())
    }

    /// Write `buf` into `req`'s buffer as `p`, which pays, one write a transaction; how many.
    fn upload(&mut self, req: Address, buf: &[u8], p: &Keypair) -> Result<usize, String> {
        let ws = writes(buf, if self.v1 { WRITE_BYTES_V1 } else { WRITE_BYTES });
        let n = ws.len();
        for (offset, bytes) in ws {
            let ix = self.ix.write(p.pubkey(), req, offset, bytes);
            self.send_paid("write", &[ix], p, &[])?;
        }
        Ok(n)
    }

    /// Seal `req`'s buffer as `p` with `s`'s pad and salt.
    fn seal(&mut self, req: Address, s: &canned::Session, p: &Keypair) -> Result<u64, String> {
        let mut ix = self.ix.seal(p.pubkey(), req, &s.pad, &s.salt, &s.buffer());
        if self.legacy_create {
            // An earlier build's `Seal`: the pad and salt, no response commitment.
            ix.data.truncate(pqtlsn_sol_wire::ix::SEAL_LEN - 32);
        }
        self.send("seal", &[ix], &[p])
    }

    /// What the seat signs to release its masked secret of `s` for `req`, over the commitment `s`
    /// posts.
    fn seat_release(&self, req: Address, s: &canned::Session) -> SeatRelease {
        SeatRelease {
            program_id: self.program.to_bytes(),
            request: req.to_bytes(),
            statement_digest: s.statement.digest(&Keccak256),
            resp_commit: s.resp_commit,
            n_records: s.records.len() as u32,
            masked: s.masked(),
        }
    }

    /// Post `rel` signed by `key` with `leaf`, to the request's seat `seat`.
    fn release_to(&mut self, req: Address, seat: Address, key: &JortsKey, rel: &SeatRelease, leaf: u32) -> Result<u64, String> {
        let sig = key.sign(leaf, &rel.digest(&Keccak256), &[leaf as u8; 20]).unwrap();
        let ix = self.ix.release(self.payer.pubkey(), req, seat, &rel.masked, &sig);
        self.send("release", &[ix], &[])
    }

    /// Post `rel` signed by `key` with `leaf`.
    fn release_signed(&mut self, req: Address, key: &JortsKey, rel: &SeatRelease, leaf: u32) -> Result<u64, String> {
        self.release_to(req, self.seat, key, rel, leaf)
    }

    /// The seat releases its masked secret of `s`, honestly, with `leaf`.
    fn release(&mut self, req: Address, s: &canned::Session, leaf: u32) -> Result<u64, String> {
        let rel = self.seat_release(req, s);
        self.release_signed(req, seat_key(), &rel, leaf)
    }

    /// Anyone (the world's payer) opens `req` from its sealed buffer to its conclusion; how many
    /// transactions.
    fn open(&mut self, req: Address) -> Result<usize, String> {
        let mut n = 0;
        while self.state(&req) == rq::RELEASED {
            let ix = self.ix.open(
                self.payer.pubkey(),
                req,
                self.buffer_of(req),
                pqtlsn_sol_client::open_budget(usize::from(self.data(&req)[rq::N_QUERIES])),
            );
            self.send("open", &[ix], &[])?;
            n += 1;
            if n > 64 {
                return Err("open did not conclude".into());
            }
        }
        Ok(n)
    }

    fn settle(&mut self, req: Address) -> Result<u64, String> {
        let requester_token = self.requester_token;
        self.settle_with(req, requester_token)
    }

    /// [`World::settle`] passing `requester_token` as the requester's account.
    fn settle_with(&mut self, req: Address, requester_token: Address) -> Result<u64, String> {
        let ix = self.ix.settle(req, self.seat, self.prover_token, requester_token, self.seat_token);
        self.send("settle", &[ix], &[])
    }

    /// A pool request with `terms`, claimed by the world's prover.
    fn create_claimed(&mut self, terms: &pqtlsn_sol_wire::ix::CreateRequest) -> Result<Address, String> {
        let req = self.create(terms)?;
        let p = self.prover.insecure_clone();
        self.send("claim", &[self.ix.claim(p.pubkey(), req)], &[&p])?;
        Ok(req)
    }

    /// The slot after which no release lands for `req`.
    fn release_end(&self, req: &Address) -> u64 {
        let d = self.data(req);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        rq::release_end(at(rq::DEADLINE_SLOT), at(rq::COMMIT_SLOT))
    }

    /// Settle `req` once its release window is over (a committed request expires then).
    fn settle_late(&mut self, req: Address) -> Result<u64, String> {
        let end = self.release_end(&req);
        if self.now().0 <= end {
            self.svm.warp_to_slot(end + 1);
        }
        self.settle(req)
    }

    /// The seat fees the seat's owner has been paid.
    fn earned(&self) -> u64 {
        self.balance(&self.seat_token)
    }

    /// The builders' fee paid so far.
    fn built(&self) -> u64 {
        self.balance(&self.builder_token)
    }

    fn data(&self, a: &Address) -> Vec<u8> {
        self.svm.get_account(a).map(|a| a.data).unwrap_or_default()
    }

    fn state(&self, req: &Address) -> u8 {
        self.data(req)[rq::STATE]
    }

    /// A token account's amount; 0 for an account that does not exist (a builders' account its
    /// owner closed).
    fn balance(&self, a: &Address) -> u64 {
        let d = self.data(a);
        if d.is_empty() {
            0
        } else {
            token::amount(&d)
        }
    }

    fn lamports(&self, a: &Address) -> u64 {
        self.svm.get_account(a).map_or(0, |a| a.lamports)
    }

    fn u32_at(&self, a: &Address, at: usize) -> u32 {
        u32::from_le_bytes(self.data(a)[at..at + 4].try_into().unwrap())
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

fn happy(w: &mut World, nonce: u64, spec: &canned::Spec) -> Address {
    let q = price_query();
    let req = w.create_request(nonce, &q);
    let sats = [nonce as u8 ^ 0x5c; 32];
    let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, nonce as u32 * 2).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    w.open(req).unwrap();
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
        assert_eq!(a.mode, rq::MODE_POOL, "a pool request, proved by a prover that claimed it");
        assert_eq!(a.date_unix, 1_796_799_600);
        let (n, cu, _) = w.meter.total("open");
        let (n_w, cu_w, b_w) = w.meter.total("write");
        let (_, cu_s, _) = w.meter.total("seal");
        let (_, cu_rel, b_rel) = w.meter.total("release");
        let (_, cu_c, b_c) = w.meter.total("commit");
        report.push(format!(
            "response {:>6} B (body {:>5}, {} records): commit {} CU {} B | write {} tx {} CU (max {} B/tx) | seal {} CU | release {} CU ({} B) | open {} tx {} CU, {:.1} CU/B",
            resp.len(), body.len(), spec_records(&spec), cu_c, b_c, n_w, cu_w, b_w, cu_s, cu_rel, b_rel, n, cu, cu as f64 / resp.len() as f64
        ));
        // Design row 3: settlement, at once (the seat's release concluded the request), pays exactly
        // the prover fee to the prover and the seat fee to the seat's owner;
        // nothing else moves.
        let (bp, br, bs, bb) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.earned(), w.built());
        w.meter = Meter::default();
        w.settle(req).unwrap();
        let (_, cu_settle, b_settle) = w.meter.total("settle");
        report.push(format!("  settle {cu_settle} CU ({b_settle} B)"));
        assert_eq!(w.balance(&w.prover_token) - bp, PROVER_FEE);
        assert_eq!(w.balance(&w.requester_token), br);
        assert_eq!(w.earned() - bs, SEAT_FEE);
        assert_eq!(w.built() - bb, BUILDER_ON_PROVER + BUILDER_ON_SEAT, "the builders' share of both fees paid");
        assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), 0);
        let r = w.requester.insecure_clone();
        // sol-review F8d: a token sent to the escrow after settlement does not strand the request.
        let escrow = w.ix.pdas.escrow(&req);
        let mut e = w.svm.get_account(&escrow).unwrap();
        let dust = u64::from_le_bytes(e.data[64..72].try_into().unwrap()) + 7;
        e.data[64..72].copy_from_slice(&dust.to_le_bytes());
        w.svm.set_account(escrow, e).unwrap();
        let before_r = w.balance(&w.requester_token);
        let rent = w.lamports(&req) + w.lamports(&escrow);
        // The buffer's rent back to the prover first (design D11), then the request.
        let buffer_rent = w.lamports(&w.buffer_of(req));
        let before_prover = w.lamports(&w.prover.pubkey());
        w.send("close_buffer", &[w.ix.close_buffer(req, w.prover.pubkey())], &[]).unwrap();
        assert_eq!(w.lamports(&w.prover.pubkey()), before_prover + buffer_rent, "the buffer's rent to the prover");
        let (before_payer, before_requester) = (w.lamports(&w.payer.pubkey()), w.lamports(&r.pubkey()));
        w.send("close", &[w.ix.close_request(r.pubkey(), req, w.requester_token, w.payer.pubkey())], &[&r]).unwrap();
        assert_eq!(w.balance(&w.requester_token) - before_r, dust, "the escrow's residue swept to the requester");
        assert!(w.svm.get_account(&req).is_none_or(|a| a.lamports == 0));
        assert_eq!(w.lamports(&w.payer.pubkey()) + tx_fee(2), before_payer + rent, "the rent back to whoever paid it");
        assert_eq!(w.lamports(&r.pubkey()), before_requester);
    }
    // The seat released for each of the three requests: a seat fee each time.
    assert_eq!(w.earned(), 3 * SEAT_FEE);
    for r in &report {
        println!("{r}");
    }
    for (label, cu, b) in w.meter.rows.iter().take(0) {
        println!("{label} {cu} {b}");
    }
}

/// Design D11, measured: the three fixtures (330 B, 1.2 kB, 16.5 kB responses), legacy and v1
/// transactions. Per response: the writes that upload it (in any order: they could go in
/// parallel), the seal, the opens (anyone, after the secret is out), and the rent the prover fronts
/// for the buffer until `CloseBuffer` returns it. The 16.5 kB response opens in at most 2
/// transactions, whichever transaction format.
#[test]
fn the_upload_is_the_commitment_measured_for_the_three_fixtures() {
    let mut report = Vec::new();
    for v1 in [false, true] {
        let mut w = World::new();
        w.v1 = v1;
        for (i, size) in [200usize, 1024, 16 * 1024].into_iter().enumerate() {
            w.meter = Meter::default();
            let resp = http(&body_of(size));
            let mut spec = canned::Spec::new(&resp);
            spec.tickets = 2;
            spec.close_notify = true;
            let req = happy(&mut w, 20 + i as u64, &spec);
            assert_eq!(w.state(&req), rq::FULFILLED, "v1 {v1}, size {size}");
            let buffer = w.buffer_of(req);
            let (buf_len, rent) = (w.data(&buffer).len(), w.lamports(&buffer));
            let (n_o, cu_o, _) = w.meter.total("open");
            let (n_w, cu_w, b_w) = w.meter.total("write");
            let (_, cu_s, _) = w.meter.total("seal");
            let (_, cu_c, b_c) = w.meter.total("commit");
            let max_o = w.meter.rows.iter().filter(|r| r.0.starts_with("open")).map(|r| r.1).max().unwrap_or(0);
            report.push(format!(
                "{} response {:>6} B (buffer {buf_len} B, rent {rent} lamports): commit {cu_c} CU {b_c} B | write {n_w} tx {cu_w} CU (max {b_w} B/tx) | seal {cu_s} CU | open {n_o} tx {cu_o} CU (max {max_o} CU/tx) | {} tx before the release",
                if v1 { "v1    " } else { "legacy" },
                resp.len(),
                1 + n_w + 1
            ));
            if size == 16 * 1024 {
                assert!(n_o <= 2, "the 16.5 kB fixture took {n_o} open transactions");
            }
        }
    }
    for r in &report {
        println!("{r}");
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

/// Fragmentation is the server's choice: a response split into records anywhere fulfils with the
/// same value. Record boundaries inside a header name, inside the blank line that ends the
/// header section, inside the queried key, inside the number token, and one byte per record; in
/// legacy transactions and in v1 ones, which carry several records each.
#[test]
fn a_response_split_anywhere_across_records_fulfils() {
    let resp = http(&body_of(200));
    let at = |needle: &[u8], into: usize| resp.windows(needle.len()).position(|x| x == needle).unwrap() + into;
    let cuts = [
        ("mid header name", at(b"Content-Type", 5)),
        ("mid CRLFCRLF", at(b"\r\n\r\n", 2)),
        ("mid key", at(b"\"price\"", 3)),
        ("mid number", at(b"0.0421", 3)),
        ("one byte per record", 1),
    ];
    for v1 in [false, true] {
        let mut w = World::new();
        w.v1 = v1;
        for (i, (what, size)) in cuts.into_iter().enumerate() {
            w.meter = Meter::default();
            let mut spec = canned::Spec::new(&resp);
            spec.record_size = size;
            let req = happy(&mut w, 40 + i as u64, &spec);
            let d = w.data(&req);
            assert_eq!(d[rq::STATE], rq::FULFILLED, "v1 {v1}, {what} (records of {size} B)");
            assert_eq!(pqtlsn_sol_wire::account::answer(&d).unwrap().value, b"0.0421", "v1 {v1}, {what}");
            let (n, cu, _) = w.meter.total("open");
            let max_cu = w.meter.rows.iter().filter(|r| r.0.starts_with("open")).map(|r| r.1).max().unwrap_or(0);
            println!("v1 {v1:<5} {what:<20} open {n} tx {cu} CU (max {max_cu} CU/tx)");
        }
    }
}

/// A full session up to (and including) the release; returns the request and the session.
fn up_to_release(w: &mut World, nonce: u64, spec: &canned::Spec) -> (Address, canned::Session) {
    let req = w.create_request(nonce, &price_query());
    let sats = [0x33 ^ nonce as u8; 32];
    let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 100 + nonce as u32).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    (req, s)
}

/// Design row 10 (D11): the upload is the commitment. After `Commit` the request is not yet
/// committed; a buffer whose second record header is `17 03 01` cannot be sealed; no seat's
/// release lands before the seal; only the submitter writes, and nothing after the seal; the seal
/// fixes `R = Keccak-256(buffer)`; nothing opens before the secret is out; then a third party opens
/// it (no lock, nothing it sends can change what opens), and once the request settled the buffer's
/// rent goes back to the prover, before which the request does not close.
#[test]
fn the_upload_is_the_commitment_sealed_once_whole_and_opened_by_anyone() {
    let mut w = World::new();
    let mut spec = canned::Spec::new(&http(&body_of(400)));
    spec.record_size = 200;
    let req = w.create_request(2, &price_query());
    let sats = [0x52; 32];
    let s = canned::session(&w.context(req), sats, [2; 32], canned::records(&spec, &sats));
    assert!(s.records.len() >= 2);
    let p = w.prover.insecure_clone();
    let buf = s.buffer();
    let ix = w.ix.commit(p.pubkey(), req, w.seat, &s.statement.to_bytes(), buf.len() as u32);
    w.send("commit", &w.with_buffer(req, buf.len(), &p, ix), &[&p]).unwrap();
    assert_eq!(w.state(&req), rq::CLAIMED, "committed to a statement, not yet sealed");
    let mut bad = buf.clone();
    bad[s.records[0].len() + 2] = 0x01;
    w.upload(req, &bad, &p).unwrap();
    let e = w.send("seal", &[w.ix.seal(p.pubkey(), req, &s.pad, &s.salt, &bad)], &[&p]).unwrap_err();
    assert!(e.contains("Custom(25)"), "a second record header 17 03 01, sealed as written: {e}");
    assert!(w.release(req, &s, 3).is_err(), "a release before the seal");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("write", &[w.ix.write(stranger.pubkey(), req, 0, &buf[..10])], &[&stranger]).is_err(), "not the submitter");
    assert!(w.send("write", &[w.ix.write(p.pubkey(), req, buf.len() as u32 - 4, &buf[..10])], &[&p]).is_err(), "past the buffer's end");
    w.upload(req, &buf, &p).unwrap();
    w.seal(req, &s, &p).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    let d = w.data(&req);
    assert_eq!(
        d[rq::RESP_COMMIT..rq::RESP_COMMIT + 32],
        pqtlsn_sol_wire::records::buffer_commitment(&Keccak256, &[&buf]),
        "R is the buffer's Keccak"
    );
    assert_eq!(u32::from_le_bytes(d[rq::N_RECORDS..rq::N_RECORDS + 4].try_into().unwrap()) as usize, s.records.len());
    assert!(w.send("write", &[w.ix.write(p.pubkey(), req, 0, &bad[..10])], &[&p]).is_err(), "a write after the seal");
    assert!(w.seal(req, &s, &p).is_err(), "sealed once");
    assert!(w.send("open", &[w.ix.open(w.payer.pubkey(), req, w.buffer_of(req), OPEN_BUDGET)], &[]).is_err(), "nothing opens before the secret");
    w.release(req, &s, 3).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // A stranger opens it, paying its own transactions, a little at a time.
    let mut opens = 0;
    while w.state(&req) == rq::RELEASED {
        w.send("open", &[w.ix.open(stranger.pubkey(), req, w.buffer_of(req), 64)], &[&stranger]).unwrap();
        opens += 1;
    }
    assert!(opens > 2);
    assert_eq!(w.state(&req), rq::FULFILLED);
    assert!(w.send("open", &[w.ix.open(stranger.pubkey(), req, w.buffer_of(req), OPEN_BUDGET)], &[&stranger]).is_err(), "concluded");
    // The buffer's rent to the prover once the request settled; the request closes after it.
    let buffer = w.buffer_of(req);
    let rent = w.lamports(&buffer);
    assert!(rent > 0);
    assert!(w.send("close_buffer", &[w.ix.close_buffer(req, p.pubkey())], &[]).is_err(), "before settlement");
    let (bp, bs) = (w.balance(&w.prover_token), w.balance(&w.opener_token));
    w.settle_late(req).unwrap();
    assert_eq!(w.balance(&w.prover_token) - bp, PROVER_FEE, "the fee is the prover's");
    assert_eq!(w.balance(&w.opener_token), bs, "the stranger's transactions earn nothing");
    let r = w.requester.insecure_clone();
    let close = |w: &mut World| w.send("close_request", &[w.ix.close_request(r.pubkey(), req, w.requester_token, w.payer.pubkey())], &[&r]);
    assert!(close(&mut w).is_err(), "the buffer first");
    assert!(w.send("close_buffer", &[w.ix.close_buffer(req, stranger.pubkey())], &[]).is_err(), "the rent is the submitter's");
    let before = w.lamports(&p.pubkey());
    w.send("close_buffer", &[w.ix.close_buffer(req, p.pubkey())], &[]).unwrap();
    assert_eq!(w.lamports(&p.pubkey()), before + rent);
    assert_eq!(w.lamports(&buffer), 0);
    close(&mut w).unwrap();
}

/// Design row 4 (§2.4 NO_ANSWER): committed records that carry no HTTP response (a record with a
/// flipped tag bit, a fatal alert, a body that stops short) cannot be told on-chain from an
/// on-path party's doing, or from a seat's that spoiled the keys, so without the response check
/// nobody is paid from them: both fees and their builders' shares go back to the requester (under
/// the check the seat is paid: `a_checked_request_faults_only_what_the_prover_committed_against_its_check`).
#[test]
fn records_with_no_http_response_settle_as_no_answer() {
    let mut w = World::new();
    let mut spec = canned::Spec::new(&http(&body_of(600)));
    spec.record_size = 200;
    let cases: [(&str, u32); 3] = [("flipped tag bit", 0x100 | 1), ("fatal alert", 0x200 | 2 << 8 | 40), ("truncated body", 0x100 | 7)];
    for (i, (what, code)) in cases.into_iter().enumerate() {
        let nonce = 3 + i as u64 * 100;
        let req = w.create_request(nonce, &price_query());
        let sats = [0x44 ^ i as u8; 32];
        let mut records = canned::records(&spec, &sats);
        match i {
            0 => {
                let n = records[1].len();
                records[1][n - 1] ^= 0x80; // the tag, committed that way
            }
            // handshake_failure, fatal, as the server's first record.
            1 => records = vec![canned::seal(&sats, 0, &[2, 40], 21, 0)],
            _ => {
                records.pop();
            }
        }
        let s = canned::session(&w.context(req), sats, [nonce as u8; 32], records);
        w.commit(req, &s).unwrap();
        w.release(req, &s, 7 + i as u32).unwrap();
        assert_eq!(w.state(&req), rq::RELEASED);
        w.open(req).unwrap();
        let d = w.data(&req);
        assert_eq!(d[rq::STATE], rq::NO_ANSWER, "{what}");
        assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), code, "{what}");
        let (bp, br, e0, b0) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.earned(), w.built());
        w.settle_late(req).unwrap();
        assert_eq!(w.balance(&w.prover_token), bp, "{what}: no prover fee");
        assert_eq!(w.balance(&w.requester_token) - br, ESCROWED, "{what}: both fees back, and their shares");
        assert_eq!(w.earned() - e0, 0, "{what}: unchecked, the seat is not paid from NO_ANSWER");
        assert_eq!(w.built() - b0, 0, "{what}: nor the builders");
    }
}

/// Every way a whole HTTP response can fail the query (the server answered the question as the
/// requester posed it) pays the prover.
/// Review 3.2: which unmatched answers pay the prover is the requester's choice, fixed at creation
/// (`rq::PROVER_PAY`). Under `PAY_ON_ANSWER` (the default) every whole HTTP response pays it;
/// under `PAY_ON_MATCH` none does and the prover fee and its builders' share go back to the
/// requester. The seat, whose release landed, is paid either way.
#[test]
fn every_server_outcome_pays_the_prover_unless_the_requester_pays_only_on_a_match() {
    let mut w = World::new();
    for pay in [rq::PAY_ON_ANSWER, rq::PAY_ON_MATCH] {
        let cases: [(&str, Vec<u8>, u32); 4] = [
            ("404", b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".to_vec(), 5),
            ("too long", http(&body_of(3_000)), 27),
            ("no match", http("{\"data\":{\"cost\":1}}"), 48),
            ("wrong type", http("{\"data\":{\"price\":\"1\"}}"), 46),
        ];
        let small = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"price")], TYPE_NUMBER, 2_000, true).unwrap();
        for (i, (name, resp, code)) in cases.clone().into_iter().enumerate() {
            let nonce = 50 + i as u64 + 10 * u64::from(pay);
            let (q, tpl) = (small.encode(), template_bytes());
            let req = w
                .create_claimed(&pqtlsn_sol_wire::ix::CreateRequest { prover_pay: pay, ..w.pool_terms(nonce, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) })
                .unwrap();
            assert_eq!(w.data(&req)[rq::PROVER_PAY], pay);
            let sats = [0x46 ^ i as u8; 32];
            let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(&resp), &sats));
            w.commit(req, &s).unwrap();
            w.release(req, &s, 9 + i as u32 + 10 * u32::from(pay)).unwrap();
            assert_eq!(w.state(&req), rq::RELEASED);
            w.open(req).unwrap();
            let d = w.data(&req);
            assert_eq!(d[rq::STATE], rq::UNANSWERED, "{name}");
            assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), code, "{name}");
            // R4: only a dated 200 with the value absent, null or of another type is a negative; the
            // rows of an unanswered request are never answers.
            use pqtlsn_sol_wire::account::{negative, result, NegativeKind};
            let want = match code {
                48 => Some(NegativeKind::Absent),
                46 => Some(NegativeKind::OtherType),
                _ => None,
            };
            assert_eq!(negative(&d).map(|n| (n.kind, n.query, n.date_unix)), want.map(|k| (k, 0, 1_796_799_600)), "{name}");
            assert_eq!(result(&d, 0), None, "{name}: no result read from an UNANSWERED request");
            let (bp, br, bs, bb) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.earned(), w.built());
            w.settle_late(req).unwrap();
            let paid = (w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br, w.earned() - bs, w.built() - bb);
            if pay == rq::PAY_ON_ANSWER {
                assert_eq!(paid, (PROVER_FEE, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT), "{name}");
            } else {
                assert_eq!(paid, (0, PROVER_FEE + BUILDER_ON_PROVER, SEAT_FEE, BUILDER_ON_SEAT), "{name}, paid only on a match");
            }
        }
    }
    // Under PAY_ON_MATCH a matched answer pays the prover in full, and says so to its consumer.
    let (q, tpl) = (price_query().encode(), template_bytes());
    let req = w
        .create_claimed(&pqtlsn_sol_wire::ix::CreateRequest { prover_pay: rq::PAY_ON_MATCH, ..w.pool_terms(70, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) })
        .unwrap();
    let sats = [0x47; 32];
    let s = canned::session(&w.context(req), sats, [70; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":2}}")), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 30).unwrap();
    w.open(req).unwrap();
    assert_eq!(pqtlsn_sol_wire::account::answer(&w.data(&req)).unwrap().prover_pay, rq::PAY_ON_MATCH);
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle(req).unwrap();
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (PROVER_FEE, 0));
    // An unknown choice is refused, and a self-proving request has no prover to pay.
    let e = w.create(&pqtlsn_sol_wire::ix::CreateRequest { prover_pay: 2, ..w.pool_terms(71, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) }).unwrap_err();
    assert!(e.contains("Custom(26)"), "{e}");
}

/// Design row 4 (§2.3 step 8): a claim that lapses with no commitment reopens the request before
/// its deadline, and a second prover fulfils it. Past the deadline an uncommitted request expires
/// and every amount goes back to whoever posted it.
#[test]
fn a_lapsed_claim_reopens_the_request_and_a_second_prover_fulfils_it() {
    let mut w = World::new();
    let req = w.create_request(60, &price_query());
    let sats = [0x60; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats);
    let s = canned::session(&w.context(req), sats, [60; 32], records.clone());
    assert!(w.settle(req).is_err(), "inside the window, before the deadline");
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.commit(req, &s).is_err(), "commit after the window");
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle(req).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED]), (rq::OPEN, 0), "reopened, not settled");
    assert_eq!(d[rq::SUBMITTER..rq::SUBMITTER + 32], [0; 32]);
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (0, 0), "nothing moved");
    assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), ESCROWED);
    // A second prover claims and fulfils.
    let second = Keypair::new();
    w.svm.airdrop(&second.pubkey(), 1_000_000_000).unwrap();
    let second_token = token_acct(&mut w.svm, &second.pubkey(), 0);
    w.send("claim", &[w.ix.claim(second.pubkey(), req)], &[&second]).unwrap();
    w.svm.warp_to_slot(w.now().0 + 1);
    let mut ctx = w.context(req);
    ctx.submitter = second.pubkey().to_bytes();
    let s2 = canned::session(&ctx, sats, [61; 32], records);
    assert!(w.commit(req, &s2).is_err(), "the first prover no longer commits");
    w.commit_by(req, &s2, &second).unwrap();
    w.release(req, &s2, 61).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let b2 = w.balance(&second_token);
    let ix = w.ix.settle(req, w.seat, second_token, w.requester_token, w.seat_token);
    w.send("settle", &[ix], &[]).unwrap();
    assert_eq!(w.balance(&second_token) - b2, PROVER_FEE, "the seat released: settled at once");

    // Claimed and lapsed past the deadline: expired, every amount back to whoever posted it.
    let req = w.create_request_with(62, &price_query(), 50, 10);
    w.svm.warp_to_slot(w.now().0 + 51);
    let (bp, br, bb) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.built());
    w.settle(req).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::EXPIRED);
    assert_eq!(d[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_UNCOMMITTED.to_le_bytes());
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (0, ESCROWED));
    assert_eq!(w.built(), bb, "nobody paid: the builders neither");
}

/// Design row 3 (D1, D2): fees are the amounts the request names, and the builders' share of each,
/// escrowed at creation, and the program pins the server from its name and key. No account the
/// requester, the prover or a seat does not name takes part but the builders' account the build
/// fixes: there is no treasury, configuration or server account.
#[test]
fn fees_are_the_requests_amounts_and_the_server_id_is_computed() {
    let mut w = World::new();
    let br = w.balance(&w.requester_token);
    let req = w.create_request(15, &price_query());
    let escrow = w.ix.pdas.escrow(&req);
    assert_eq!(br - w.balance(&w.requester_token), ESCROWED, "the prover fee, the seat fee and the builders' share of each");
    assert_eq!(w.balance(&escrow), ESCROWED, "and nothing more once claimed");
    let d = w.data(&req);
    assert_eq!(d[rq::SERVER_ID..rq::SERVER_ID + 32], digest::server_id(&Keccak256, SERVER_NAME, &SPKI).unwrap());
    assert_eq!(d[rq::SPKI_SHA256..rq::SPKI_SHA256 + 32], SPKI);
    let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    assert_eq!((at(rq::PROVER_FEE), at(rq::SEAT_FEE)), (PROVER_FEE, SEAT_FEE));
    assert_eq!((at(rq::BUILDER_ON_PROVER), at(rq::BUILDER_ON_SEAT)), (BUILDER_ON_PROVER, BUILDER_ON_SEAT));
    let f = pqtlsn_sol_wire::account::fees(&d).unwrap();
    assert_eq!((f.builder(), f.total()), (BUILDER_ON_PROVER + BUILDER_ON_SEAT, ESCROWED), "what an explorer shows");
    // A statement naming the server under another key (Keccak of the name and another SPKI) is
    // refused at commit.
    let sats = [0x15; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":3}}")), &sats);
    let mut ctx = w.context(req);
    ctx.server_id = digest::server_id(&Keccak256, SERVER_NAME, &[0x5b; 32]).unwrap();
    let e = w.commit(req, &canned::session(&ctx, sats, [15; 32], records.clone())).unwrap_err();
    assert!(e.contains("Custom(3)"), "another server key: {e}");
    let s = canned::session(&w.context(req), sats, [15; 32], records);
    // Every account of every instruction of the request's life is one of its parties', a PDA of
    // the request, the seat, the mint, a program or a sysvar.
    let ixs = [
        w.ix.commit(w.prover.pubkey(), req, w.seat, &s.statement.to_bytes(), s.buffer().len() as u32),
        w.ix.write(w.prover.pubkey(), req, 0, &[0; 8]),
        w.ix.seal(w.prover.pubkey(), req, &s.pad, &s.salt, &s.buffer()),
        w.ix.open(w.payer.pubkey(), req, w.ix.pdas.buffer(&w.prover.pubkey(), &req), 64),
        w.ix.close_buffer(req, w.prover.pubkey()),
        w.ix.settle(req, w.seat, w.prover_token, w.requester_token, w.seat_token),
        w.ix.claim(w.prover.pubkey(), req),
        w.ix.release(w.payer.pubkey(), req, w.seat, &[0; 32], &[0; 868]),
        w.ix.create_request(w.payer.pubkey(), w.requester.pubkey(), w.requester_token, w.seat, &w.pool_terms(15, &[], &[], 1, 1)),
    ];
    let known = [
        w.payer.pubkey(),
        w.requester.pubkey(),
        w.prover.pubkey(),
        w.requester_token,
        w.prover_token,
        req,
        escrow,
        w.seat,
        w.seat_token,
        w.ix.pdas.buffer(&w.prover.pubkey(), &req),
        dregg_mint(),
        token_2022(),
        pqtlsn_sol_client::SYSTEM,
        // The builders' account, which the build fixes (`CreateRequest` and `Settle` take only it).
        w.builder_token,
    ];
    for ix in &ixs {
        for m in &ix.accounts {
            assert!(known.contains(&m.pubkey), "an account no party names: {}", m.pubkey);
        }
    }
    w.commit(req, &s).unwrap();
    w.release(req, &s, 150).unwrap();
    w.open(req).unwrap();
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle(req).unwrap();
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (PROVER_FEE, 0));
    assert_eq!(w.earned(), SEAT_FEE);
}

#[test]
fn commit_refusals() {
    let mut w = World::new();
    let req = w.create_request(6, &price_query());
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
    assert!(try_with(&mut w, &|s| s.engine = 5).is_err(), "resumption");
    assert!(try_with(&mut w, &|s| s.engine = 3).is_err(), "split hybrid");
    assert!(try_with(&mut w, &|s| s.binding = 1).is_err(), "seat-bound request");
    assert!(try_with(&mut w, &|s| s.split = 1).is_err(), "key-update split");
    assert!(try_with(&mut w, &|s| s.release = pqtlsn_sol_wire::statement::Release::Relayed).is_err(), "relayed release");
    assert!(try_with(&mut w, &|s| s.suite = 0x1301).is_err(), "AES suite");
    assert!(try_with(&mut w, &|s| s.time_unix -= 1_000).is_err(), "stale statement");
    // One seat on the chain path: a statement of a quorum is refused.
    assert!(
        try_with(&mut w, &|s| {
            s.seats = 3;
            s.threshold = 2;
        })
        .is_err(),
        "2 of 3"
    );
    // Junk commitment from a key other than the submitter.
    let other = Keypair::new();
    w.svm.airdrop(&other.pubkey(), 1_000_000_000).unwrap();
    let ix = w.ix.commit(other.pubkey(), req, w.seat, &good.statement.to_bytes(), good.buffer().len() as u32);
    assert!(w.send("commit", &[ix], &[&other]).is_err(), "non-submitter");
    // The commitment carries no pad: the pad goes on-chain only at the seal, once `R` is fixed.
    let p = w.prover.insecure_clone();
    let buf = good.buffer();
    let ix = w.ix.commit(p.pubkey(), req, w.seat, &good.statement.to_bytes(), buf.len() as u32);
    w.send("commit", &w.with_buffer(req, buf.len(), &p, ix), &[&p]).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::PAD..rq::PAD + 32], [0; 32], "no pad before the seal");
    assert_eq!(d[rq::PAD_COMMIT..rq::PAD_COMMIT + 32], good.statement.pad_commit, "the pad commitment, from the statement");
    assert!(w.commit(req, &good).is_err(), "a second commitment under the authenticated engine is a reroll");
    w.upload(req, &buf, &p).unwrap();
    // sol-review-3 H1: the pad and salt must open the statement's pad commitment.
    for (what, pad, salt) in [("another pad", [1; 32], good.salt), ("another salt", good.pad, [2; 32])] {
        let s = canned::Session { pad, salt, ..good.clone() };
        let e = w.seal(req, &s, &p).unwrap_err();
        assert!(e.contains("Custom(21)"), "{what}: {e}");
        assert_eq!(w.state(&req), rq::CLAIMED, "{what}: not sealed");
    }
    w.seal(req, &good, &p).unwrap();
    assert_eq!(w.data(&req)[rq::PAD..rq::PAD + 32], good.pad, "the pad, at the seal");
    // The release: a masked secret that, xor the posted pad, is not the committed secret lands
    // nothing (the transaction fails whole: its leaf is not spent); the seat's true one releases;
    // nothing is taken after it.
    let mut wrong = w.seat_release(req, &good);
    wrong.masked[3] ^= 0x40;
    let e = w.release_signed(req, seat_key(), &wrong, 11).unwrap_err();
    assert!(e.contains("Custom(9)"), "not the committed secret: {e}");
    assert_eq!(w.state(&req), rq::COMMITTED);
    w.release(req, &good, 11).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    assert!(w.release(req, &good, 12).is_err(), "one release");
    w.open(req).unwrap();
    // The seat released: nothing can change the outcome, so it settles at once.
    let br = w.balance(&w.requester_token);
    w.settle(req).unwrap();
    assert_eq!(w.earned(), SEAT_FEE);
    assert_eq!(w.balance(&w.requester_token), br, "nothing back to the requester");
    let _ = sats;
}

/// sol-review-3 H1: a seat that hands what it holds to a party on the prover's network path
/// (`SATS_0 xor pad`) lets that party seal records only under `SATS_0 xor pad`, never under
/// `SATS_0`: records it injects in the server's place, committed by an honest prover, do not
/// fulfil. The control: the server's records under `SATS_0` do.
#[test]
fn records_sealed_under_what_a_seat_holds_do_not_fulfil() {
    let mut w = World::new();
    let sats = [0x4a; 32];
    let honest = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":2}}")), &sats);
    let session = |w: &World, req: Address, records: Vec<Vec<u8>>| {
        let mut s = canned::session(&w.context(req), sats, [8; 32], records);
        s.statement.engine = ENGINE_ASYMMETRIC_SHARED;
        s
    };
    let req = w.create_request(80, &price_query());
    // What the seat holds: SATS_0 xor pad.
    let held = session(&w, req, honest.clone()).masked();
    assert_ne!(held, sats);
    let injected = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &held);
    let s = session(&w, req, injected);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 800).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED, "the program recovers SATS_0 from the release and the posted pad");
    assert!(w.open(req).is_err() || w.state(&req) != rq::FULFILLED, "injected records do not fulfil");
    assert_ne!(w.state(&req), rq::FULFILLED);
    // The control: the server's records, sealed under SATS_0.
    let req = w.create_request(81, &price_query());
    let s = session(&w, req, honest);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 801).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// The seat's release is taken once, before its window ends: after it released the request
/// nothing more is taken, concluded or not, and past the window nothing at all.
#[test]
fn the_release_is_taken_once_and_only_in_its_window() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":3}}"));
    let (req, s) = up_to_release(&mut w, 31, &spec);
    assert!(w.release(req, &s, 131).is_err(), "released: a second release is refused");
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    assert!(w.release(req, &s, 132).is_err(), "concluded");
    w.settle(req).unwrap();
    assert_eq!(w.earned(), SEAT_FEE);
    // Committed and never released: past the window nothing is taken.
    let req = w.create_request(35, &price_query());
    let sats = [0x35; 32];
    let s = canned::session(&w.context(req), sats, [35; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    w.svm.warp_to_slot(w.release_end(&req) + 1);
    assert!(w.release(req, &s, 135).is_err(), "past the release window");
}

/// sol-review-3 M1: a commitment just before the deadline leaves the seat the release window
/// after it (a seat may release only on the finalized commitment); the seat is silent only after it.
#[test]
fn a_commitment_at_the_deadline_leaves_the_seats_their_release_window() {
    let mut w = World::new();
    let req = w.create_request_with(32, &price_query(), 400, 400);
    let sats = [0x32; 32];
    let s = canned::session(&w.context(req), sats, [32; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline - 5);
    w.commit(req, &s).unwrap();
    w.svm.warp_to_slot(deadline + 1);
    assert!(w.settle(req).is_err(), "the seat's release window is still open");
    w.svm.warp_to_slot(deadline - 5 + rq::RELEASE_WINDOW_SLOTS);
    w.release(req, &s, 132).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // Released after the deadline: anyone opens it whenever.
    w.svm.warp_to_slot(deadline + 1_000);
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    // The control: past the window a release is refused and the request expires, the seat silent.
    let req2 = w.create_request_with(33, &price_query(), 400, 400);
    let s2 = canned::session(&w.context(req2), sats, [33; 32], s.records.clone());
    let deadline2 = u64::from_le_bytes(w.data(&req2)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline2 - 5);
    w.commit(req2, &s2).unwrap();
    w.svm.warp_to_slot(deadline2 - 5 + rq::RELEASE_WINDOW_SLOTS + 1);
    assert!(w.release(req2, &s2, 133).is_err(), "past the release window");
    w.settle(req2).unwrap();
    assert_eq!(w.data(&req2)[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_SEAT_SILENT.to_le_bytes());
}

/// sol-review F1 (coordinator #9752): a seat's signature names the commitment it read. A release
/// signed over another response commitment, another record count, another statement, another
/// request or another program, or posted with another masked secret than it signed, is refused.
#[test]
fn a_release_signed_for_another_commitment_is_refused() {
    let mut w = World::new();
    let req = w.create_request(12, &price_query());
    let sats = [0x12; 32];
    let s = canned::session(&w.context(req), sats, [12; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats));
    w.commit(req, &s).unwrap();
    let good = w.seat_release(req, &s);
    let forged_records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &sats);
    let r2 = pqtlsn_sol_wire::records::buffer_commitment(&Keccak256, &forged_records.iter().map(Vec::as_slice).collect::<Vec<_>>());
    for (what, rel, sent) in [
        ("another response commitment", SeatRelease { resp_commit: r2, ..good }, good.masked),
        ("another record count", SeatRelease { n_records: good.n_records + 1, ..good }, good.masked),
        ("another statement", SeatRelease { statement_digest: [1; 32], ..good }, good.masked),
        ("another request", SeatRelease { request: [1; 32], ..good }, good.masked),
        ("another program", SeatRelease { program_id: [1; 32], ..good }, good.masked),
        ("another masked secret than the one signed", good, [0x5e; 32]),
    ] {
        let sig = seat_key().sign(40, &rel.digest(&Keccak256), &[1; 20]).unwrap();
        let ix = w.ix.release(w.payer.pubkey(), req, w.seat, &sent, &sig);
        assert!(w.send("release", &[ix], &[]).is_err(), "{what}");
    }
    w.release(req, &s, 41).unwrap();
}

/// Design D5: either engine on any request (no engine floor; peeking is no longer a concern and
/// forges nothing).
#[test]
fn the_asymmetric_engine_is_accepted_and_forges_nothing() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":2}}"));
    let sats = [0x49; 32];
    let session = |w: &World, req: Address| {
        let mut s = canned::session(&w.context(req), sats, [7; 32], canned::records(&spec, &sats));
        s.statement.engine = ENGINE_ASYMMETRIC_SHARED;
        s
    };
    // Attested by the one notary, opened and fulfilled.
    let req = w.create_request(7, &price_query());
    let s = session(&w, req);
    w.commit(req, &s).unwrap();
    // sol-review F1: once the notary has signed and released, the prover holds the keys and could
    // encrypt records of its own; a second commitment of them under the same statement (which the
    // signature covers, and which names no response) is refused, as is the same one again.
    let forged = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &sats);
    let mut s2 = s.clone();
    s2.resp_commit = pqtlsn_sol_wire::records::buffer_commitment(&Keccak256, &forged.iter().map(Vec::as_slice).collect::<Vec<_>>());
    s2.records = forged;
    assert!(w.commit(req, &s2).is_err(), "a second commitment with records the prover made");
    assert!(w.commit(req, &s).is_err(), "any second commitment");
    // And a release the notary signed for another commitment does not carry over: the program
    // checks it against the commitment it stores.
    let mut rel = w.seat_release(req, &s);
    rel.resp_commit = s2.resp_commit;
    assert!(w.release_signed(req, seat_key(), &rel, 699).is_err(), "signed over the forged commitment");
    w.release(req, &s, 700).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // The sealed records open and fulfil.
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// Design D9: no stake and no slashing. A leaf is safe because the seat's journal never signs
/// twice with it and the seat's bitmap refuses a second release under it; the instructions that
/// staked, slashed and logged rotated-out keys (tags 5, 14, 15, 18, 20, 22) are refused as unknown.
#[test]
fn a_reused_leaf_is_refused_and_stake_and_slashing_are_gone() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":3}}"));
    let (_, _s1) = up_to_release(&mut w, 8, &spec);
    // Seat 0 used leaf 108 for request 8; using it again for request 9 is refused on-chain.
    let req2 = w.create_request(9, &price_query());
    let sats = [0x50; 32];
    let s2 = canned::session(&w.context(req2), sats, [9; 32], canned::records(&spec, &sats));
    w.commit(req2, &s2).unwrap();
    assert!(w.release(req2, &s2, 108).is_err(), "leaf reuse");
    w.release(req2, &s2, 109).unwrap();
    // The retired tags, with the accounts and data they took, are unknown instructions now.
    let p = w.payer.pubkey();
    let tok = token_acct(&mut w.svm, &p, 1_000_000);
    let accounts = vec![
        AccountMeta::new(p, true),
        AccountMeta::new(w.seat, false),
        AccountMeta::new(tok, false),
        AccountMeta::new_readonly(dregg_mint(), false),
        AccountMeta::new_readonly(token_2022(), false),
    ];
    // Stake and slashing (5, 14, 15, 18, 20, 22); seat sets and what only they had: their creation
    // (3, 27), a release, rotation and expiry naming a seat index (9, 4, 17), the reconstruction
    // from t shares (10), the vault's withdrawal (16), closing a set (19), a fact release naming a
    // seat index (29).
    for tag in [3u8, 4, 5, 9, 10, 14, 15, 16, 17, 18, 19, 20, 22, 27, 29] {
        let mut data = vec![tag, 0];
        data.extend(1_000u64.to_le_bytes());
        let ix = Instruction { program_id: w.program, accounts: accounts.clone(), data };
        let e = w.send("retired", &[ix], &[]).unwrap_err();
        assert!(e.contains("InvalidInstructionData"), "tag {tag}: {e}");
    }
    assert_eq!(w.balance(&tok), 1_000_000, "nothing moved");
}

#[test]
fn rotation_replaces_a_seats_root_and_logs_it() {
    let mut w = World::new();
    let new = JortsKey::generate([0x77; 32], [0x78; 20]);
    let new_pk = new.public_key();
    let exp = SEAT_EXPIRY + 5;
    let d = pqtlsn_sol_wire::ix::Rotation {
        program_id: w.program.to_bytes(),
        seat: w.seat.to_bytes(),
        epoch: 0,
        new_pk_seed: new_pk[..20].try_into().unwrap(),
        new_pk_root: new_pk[20..].try_into().unwrap(),
        new_expiry: exp,
    }
    .digest(&Keccak256);
    // sol-review F8c: a leaf that signed a release cannot sign the rotation as well.
    let req = w.create_request(79, &price_query());
    let sats = [0x79; 32];
    let s = canned::session(&w.context(req), sats, [79; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 4).unwrap();
    let reused = seat_key().sign(4, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp, &reused)], &[]).is_err(), "a leaf spent on a release");
    let bad = other_key().sign(5, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp, &bad)], &[]).is_err(), "signed by another key");
    let sig = seat_key().sign(5, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp + 1, &sig)], &[]).is_err(), "expiry not the signed one");
    // The seat and the new key's record (review K1): no log of the keys it held.
    let rot = w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp, &sig);
    let record = w.ix.pdas.key(&new_pk);
    assert_eq!(rot.accounts.iter().map(|m| m.pubkey).collect::<Vec<_>>(), [w.payer.pubkey(), w.seat, record, pqtlsn_sol_client::SYSTEM]);
    w.send("rotate", &[rot], &[]).unwrap();
    assert_eq!(w.data(&record), pqtlsn_sol_wire::account::key::MAGIC);
    assert_eq!(pqtlsn_sol_wire::account::seat::link_key(&w.data(&w.seat)), Some(LINK_KEY), "a rotation keeps the link key");
    let d = w.data(&w.seat);
    let st = |a: usize, n: usize| d[a..a + n].to_vec();
    use pqtlsn_sol_wire::account::seat as seat_layout;
    assert_ne!(st(seat_layout::PK_SEED, 40), st(seat_layout::FIRST_PK_SEED, 40), "the current key is the new one");
    assert!(opens_its_own_address(&w), "a rotated seat still opens its address from its own bytes");
    assert!(w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "rotation event logged: {:?}", w.last_logs);
    // The replayed rotation is refused (the epoch moved).
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp, &sig)], &[]).is_err());
    // The rotated-out key no longer counts; the new one does.
    let req = w.create_request(80, &price_query());
    let sats = [0x80; 32];
    let s = canned::session(&w.context(req), sats, [80; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    w.commit(req, &s).unwrap();
    assert!(w.release(req, &s, 30).is_err(), "rotated-out root");
    let rel = w.seat_release(req, &s);
    w.release_signed(req, &new, &rel, 30).unwrap();
}

/// Review K1 (Kimi, program): a seat rotating back to a key it held, its current one included,
/// would have its spent leaves cleared under the same key, and a leaf would sign two releases; a
/// second seat made with a held key would keep a second bitmap for it. A key is accepted once.
#[test]
fn a_key_is_accepted_once_so_a_leaf_never_signs_twice() {
    let mut w = World::new();
    let pk = seat_key().public_key();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":4}}"));
    let req = w.create_request(81, &price_query());
    let sats = [0x81; 32];
    let s = canned::session(&w.context(req), sats, [81; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 4).unwrap();
    let rotation = |w: &World, epoch: u32, to: &[u8; 40], exp: u64| {
        pqtlsn_sol_wire::ix::Rotation {
            program_id: w.program.to_bytes(),
            seat: w.seat.to_bytes(),
            epoch,
            new_pk_seed: to[..20].try_into().unwrap(),
            new_pk_root: to[20..].try_into().unwrap(),
            new_expiry: exp,
        }
        .digest(&Keccak256)
    };
    let exp = SEAT_EXPIRY + 5;
    let used = "Custom(28)";
    // The current key again, validly signed with an unspent leaf: refused, nothing changed.
    let sig = seat_key().sign(5, &rotation(&w, 0, &pk, exp), &[1; 20]).unwrap();
    let e = w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &pk, exp, &sig)], &[]).unwrap_err();
    assert!(e.contains(used), "{e}");
    assert_eq!(w.u32_at(&w.seat, pqtlsn_sol_wire::account::seat::EPOCH), 0);
    // Leaf 4 stays spent for the current key.
    let req = w.create_request(82, &price_query());
    let sats = [0x82; 32];
    let s = canned::session(&w.context(req), sats, [82; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    assert!(w.release(req, &s, 4).is_err(), "leaf 4 signed a release under this key");
    // Away to a new key and back: the way back is refused.
    let new = JortsKey::generate([0x83; 32], [0x84; 20]);
    let new_pk = new.public_key();
    let sig = seat_key().sign(6, &rotation(&w, 0, &new_pk, exp), &[1; 20]).unwrap();
    w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp, &sig)], &[]).unwrap();
    let sig = new.sign(0, &rotation(&w, 1, &pk, exp), &[1; 20]).unwrap();
    let e = w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &pk, exp, &sig)], &[]).unwrap_err();
    assert!(e.contains(used), "{e}");
    // Another seat (another owner) with either key: refused; with a fresh one: made.
    let owner = Keypair::new();
    w.svm.airdrop(&owner.pubkey(), 1_000_000_000).unwrap();
    for held in [pk, new_pk] {
        let e = w.send("create_seat", &[w.ix.create_seat(owner.pubkey(), &GENESIS, &held, SEAT_EXPIRY, &LINK_KEY)], &[&owner]).unwrap_err();
        assert!(e.contains(used), "{e}");
    }
    let fresh = other_key().public_key();
    w.send("create_seat", &[w.ix.create_seat(owner.pubkey(), &GENESIS, &fresh, SEAT_EXPIRY, &LINK_KEY)], &[&owner]).unwrap();
}

/// Whether the seat account's own bytes (`seat::opening`: genesis, first Jorts key and expiry, link
/// key) and owner derive its address under the program: what a prover checks before it takes the
/// link key (`pqtlsn_mpc::chain::opened_link_key`).
fn opens_its_own_address(w: &World) -> bool {
    use pqtlsn_sol_wire::account::seat as st;
    let d = w.data(&w.seat);
    let owner: [u8; 32] = d[st::OWNER..st::OWNER + 32].try_into().unwrap();
    let digest = st::digest(&Keccak256, &owner, &st::opening(&d).expect("a live seat")).unwrap();
    Address::find_program_address(&[pqtlsn_sol_wire::account::SEAT_SEED, &digest], &w.program).0 == w.seat
}

/// Review K3 (Kimi, program): `ExpireSeat` ends the key in its own slot, so the expired key can
/// neither release nor rotate itself a new expiry in the rest of that slot.
#[test]
fn an_expired_key_is_dead_in_the_slot_it_was_expired() {
    let mut w = World::new();
    let req = w.create_request(83, &price_query());
    let sats = [0x83; 32];
    let s = canned::session(&w.context(req), sats, [83; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats));
    w.commit(req, &s).unwrap();
    let owner = w.seat_owner.insecure_clone();
    w.send("expire_seat", &[w.ix.expire_seat(owner.pubkey(), w.seat)], &[&owner]).unwrap();
    let (slot, _) = w.now();
    let expired = "Custom(19)";
    let e = w.release(req, &s, 31).unwrap_err();
    assert!(e.contains(expired), "a release in the expiring slot: {e}");
    let new = JortsKey::generate([0x85; 32], [0x86; 20]);
    let new_pk = new.public_key();
    let d = pqtlsn_sol_wire::ix::Rotation {
        program_id: w.program.to_bytes(),
        seat: w.seat.to_bytes(),
        epoch: 0,
        new_pk_seed: new_pk[..20].try_into().unwrap(),
        new_pk_root: new_pk[20..].try_into().unwrap(),
        new_expiry: slot + 100,
    }
    .digest(&Keccak256);
    let sig = seat_key().sign(32, &d, &[1; 20]).unwrap();
    let e = w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, slot + 100, &sig)], &[]).unwrap_err();
    assert!(e.contains(expired), "a rotation in the expiring slot: {e}");
    assert_eq!(w.now().0, slot, "all in the slot of the expiry");
}

#[test]
fn an_expired_seat_cannot_release() {
    let mut w = World::new();
    let req = w.create_request(81, &price_query());
    let sats = [0x81; 32];
    let s = canned::session(&w.context(req), sats, [81; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats));
    w.commit(req, &s).unwrap();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("expire_seat", &[w.ix.expire_seat(stranger.pubkey(), w.seat)], &[&stranger]).is_err(), "not the owner");
    // sol-review F8e: a requester cannot silence the seat a committed request waits on.
    let r = w.requester.insecure_clone();
    assert!(w.send("expire_seat", &[w.ix.expire_seat(r.pubkey(), w.seat)], &[&r]).is_err(), "the requester");
    let owner = w.seat_owner.insecure_clone();
    w.send("expire_seat", &[w.ix.expire_seat(owner.pubkey(), w.seat)], &[&owner]).unwrap();
    assert!(w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "expiry event logged");
    assert!(opens_its_own_address(&w), "a seat whose expiry was lowered still opens its address from its own bytes");
    let (slot, _) = w.now();
    w.svm.warp_to_slot(slot + 1);
    assert!(w.release(req, &s, 31).is_err(), "expired seat");
    assert_eq!(w.state(&req), rq::COMMITTED);
}

#[test]
fn committed_but_never_released_is_the_seats_silence_at_the_deadline() {
    let mut w = World::new();
    let req = w.create_request(10, &price_query());
    let sats = [0x10; 32];
    let s = canned::session(&w.context(req), sats, [10; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats));
    w.commit(req, &s).unwrap();
    // The seat stays silent.
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.settle(req).is_err(), "before the deadline");
    w.svm.warp_to_slot(w.now().0 + 3_000);
    assert!(w.release(req, &s, 51).is_err(), "a release after the deadline");
    let (br, bp) = (w.balance(&w.requester_token), w.balance(&w.prover_token));
    w.settle(req).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::EXPIRED);
    assert_eq!(d[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_SEAT_SILENT.to_le_bytes());
    assert!(w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "the silent seat is logged");
    // Committed in time, not released: the requester gets every fee back, the prover and the seat
    // nothing.
    assert_eq!((w.balance(&w.requester_token) - br, w.balance(&w.prover_token) - bp), (ESCROWED, 0));
}

/// sol-review F2 under design D11: a prover that has read the released answer and dislikes it
/// cannot withhold it. The seat posted its release itself and the response is in the
/// sealed buffer, so anyone opens it, at any time; settlement waits for that, and nothing is
/// forfeited (there is no unopened outcome).
#[test]
fn a_released_answer_cannot_be_withheld_anyone_opens_it() {
    let mut w = World::new();
    let req = w.create_request(13, &price_query());
    let sats = [0x13; 32];
    let s = canned::session(&w.context(req), sats, [13; 32], canned::records(&canned::Spec::new(&http(&body_of(1_500))), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 60).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // The prover opens nothing; long after the deadline the request is still released, not lost.
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline + 100_000);
    assert!(w.settle(req).is_err(), "released and not opened: nothing to settle yet");
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let (br, bp) = (w.balance(&w.requester_token), w.balance(&w.prover_token));
    w.settle(req).unwrap();
    assert_eq!((w.balance(&w.requester_token) - br, w.balance(&w.prover_token) - bp), (0, PROVER_FEE));
    assert_eq!(w.earned(), SEAT_FEE);
}

/// A release that lands at the deadline: the response opens after it, and the prover is paid as
/// usual.
#[test]
fn a_late_release_opens_after_the_deadline_and_pays() {
    let mut w = World::new();
    let req = w.create_request(14, &price_query());
    let sats = [0x14; 32];
    let s = canned::session(&w.context(req), sats, [14; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":7}}")), &sats));
    w.commit(req, &s).unwrap();
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.svm.warp_to_slot(deadline);
    w.release(req, &s, 70).unwrap();
    w.svm.warp_to_slot(deadline + 10);
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let bp = w.balance(&w.prover_token);
    w.settle_late(req).unwrap();
    assert_eq!(w.balance(&w.prover_token) - bp, PROVER_FEE);
}

/// The example consumer (sol-review F4): configured once by its upgrade authority, asked only by
/// its admin with its own terms, and it takes an answer only to its own query.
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
    // Name the payer the consumer's upgrade authority.
    let pd = program_data(&consumer_prog);
    let mut a = w.svm.get_account(&pd).unwrap();
    a.data[12] = 1;
    a.data[13..45].copy_from_slice(&p.to_bytes());
    w.svm.set_account(pd, a).unwrap();
    let url = b"https://api.example.com/v1/price?symbol=DREGG";
    let (sol_program, pdas, set) = (w.program, w.ix.pdas, w.seat);
    let init_data = |q: &Query| {
        let mut d = vec![0u8];
        d.extend(sol_program.as_ref());
        d.extend(600u32.to_le_bytes());
        d.extend(p.to_bytes());
        for v in [PROVER_FEE, SEAT_FEE, 2_000, CLAIM_WINDOW] {
            d.extend(v.to_le_bytes());
        }
        d.extend(set.to_bytes());
        d.extend(SPKI);
        d.push(SERVER_NAME.len() as u8);
        d.extend(SERVER_NAME);
        let tpl = template_bytes();
        d.extend((tpl.len() as u16).to_le_bytes());
        d.extend(&tpl);
        d.extend((url.len() as u16).to_le_bytes());
        d.extend(url);
        d.extend(q.encode());
        d
    };
    let init = |who: Address, d: Vec<u8>| Instruction {
        program_id: consumer_prog,
        accounts: vec![
            AccountMeta::new(who, true),
            AccountMeta::new(consumer, false),
            AccountMeta::new_readonly(pqtlsn_sol_client::SYSTEM, false),
            AccountMeta::new_readonly(pd, false),
        ],
        data: d,
    };
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    assert!(w.send("consumer_init", &[init(stranger.pubkey(), init_data(&price_query()))], &[&stranger]).is_err(), "not the upgrade authority");
    // Lamports sent to the consumer's address beforehand do not block its creation (F5).
    w.svm.airdrop(&consumer, 1_000_000).unwrap();
    w.send("consumer_init", &[init(p, init_data(&price_query()))], &[]).unwrap();
    let consumer_token = token_acct(&mut w.svm, &consumer, 10 * ESCROWED);

    let m = |a: Address, wr: bool| if wr { AccountMeta::new(a, false) } else { AccountMeta::new_readonly(a, false) };
    let ask = |w: &World, asker: Address, nonce: u64| {
        let req = w.ix.pdas.request(&consumer, nonce);
        Instruction {
            program_id: consumer_prog,
            accounts: vec![
                AccountMeta::new(asker, true),
                m(consumer, false),
                m(req, true),
                m(w.ix.pdas.escrow(&req), true),
                m(w.seat, true),
                m(consumer_token, true),
                m(dregg_mint(), false),
                m(token_2022(), false),
                m(pqtlsn_sol_client::SYSTEM, false),
                m(w.program, false),
                m(w.builder_token, false),
            ],
            data: [vec![1u8], nonce.to_le_bytes().to_vec()].concat(),
        }
    };
    assert!(w.send_signed_v0("consumer_ask", &[ask(&w, stranger.pubkey(), 76)], &stranger).is_err(), "only the admin asks");
    assert_eq!(w.balance(&consumer_token), 10 * ESCROWED);
    let nonce = 77u64;
    let req = w.ix.pdas.request(&consumer, nonce);
    w.send_v0("consumer_ask", &[ask(&w, p, nonce)]).unwrap();
    assert_eq!(w.balance(&consumer_token), 9 * ESCROWED);
    let d = w.data(&req);
    assert_eq!(d[rq::SERVER_ID..rq::SERVER_ID + 32], w.server_id, "the server the consumer pinned by name and key");
    assert_eq!(d[rq::TEMPLATE..rq::TEMPLATE + 32], template());
    assert_eq!(rq::template_bytes(&d), Some(&template_bytes()[..]), "a pool prover reads the request from the account");
    assert_eq!(d[rq::QUERY..rq::QUERY + L::QUERY_LEN], price_query().encode()[..], "the consumer's own query");

    let use_ix = |nonce: u64| Instruction {
        program_id: consumer_prog,
        accounts: vec![m(consumer, true), m(pdas.request(&consumer, nonce), false)],
        data: [vec![2u8], nonce.to_le_bytes().to_vec()].concat(),
    };
    assert!(w.send("consumer_use", &[use_ix(nonce)], &[]).is_err(), "not fulfilled yet");

    let pr = w.prover.insecure_clone();
    w.send("claim", &[w.ix.claim(pr.pubkey(), req)], &[&pr]).unwrap();
    w.svm.warp_to_slot(w.now().0 + 1);
    let sats = [0x61; 32];
    let mut spec = canned::Spec::new(&http(&body_of(500)));
    spec.tickets = 1;
    let s = canned::session(&w.context(req), sats, [0x77; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 900).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let cu = w.send("consumer_use", &[use_ix(nonce)], &[]).unwrap();
    let c = w.data(&consumer);
    assert_eq!(u64::from_le_bytes(c[L::PRICE_MICRO..L::PRICE_MICRO + 8].try_into().unwrap()), 42_100);
    println!("consumer Use (read path, no CPI): {cu} CU");

    // An answer to another query (another numeric field of the same server) at an address the
    // consumer would read is refused; the same account with the consumer's own query is taken.
    let other = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"volume")], TYPE_NUMBER, 1 << 20, true).unwrap();
    // sol-review-3 L3: the same answer again is refused (never older than the price held).
    assert!(w.send("consumer_use", &[use_ix(nonce)], &[]).is_err(), "not newer than the price held");
    // A newer answer, one second later by the server's Date.
    let mut forged = w.svm.get_account(&req).unwrap();
    let date = u64::from_le_bytes(forged.data[rq::RESULT_DATE..rq::RESULT_DATE + 8].try_into().unwrap());
    forged.data[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(date + 1).to_le_bytes());
    forged.data[rq::QUERY..rq::QUERY + L::QUERY_LEN].copy_from_slice(&other.encode());
    w.svm.set_account(w.ix.pdas.request(&consumer, 78), forged.clone()).unwrap();
    assert!(w.send("consumer_use", &[use_ix(78)], &[]).is_err(), "an answer to another query");
    forged.data[rq::QUERY..rq::QUERY + L::QUERY_LEN].copy_from_slice(&price_query().encode());
    // Coordinator Q11: another seat, another requester. (Either engine:
    // design D5.)
    let refused_with = |w: &mut World, f: &dyn Fn(&mut Vec<u8>)| {
        let mut a = forged.clone();
        f(&mut a.data);
        w.svm.set_account(w.ix.pdas.request(&consumer, 78), a).unwrap();
        w.send("consumer_use", &[use_ix(78)], &[]).is_err()
    };
    assert!(refused_with(&mut w, &|d| d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&[9; 32])), "another seat");
    assert!(refused_with(&mut w, &|d| d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&[9; 32])), "another requester");
    w.svm.set_account(w.ix.pdas.request(&consumer, 78), forged.clone()).unwrap();
    w.send("consumer_use", &[use_ix(78)], &[]).unwrap();
    assert!(w.send("consumer_use", &[use_ix(nonce)], &[]).is_err(), "the older answer cannot roll the price back");
    // Review K6: a Date after the chain's clock is refused (else it holds off every honest newer
    // answer until then); one at the clock's own second is taken.
    let now = w.now().1 as u64;
    for (date, taken) in [(now + 86_400, false), (now + 1, false), (now, true)] {
        let mut a = forged.clone();
        a.data[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes());
        w.svm.set_account(w.ix.pdas.request(&consumer, 79), a).unwrap();
        let r = w.send("consumer_use", &[use_ix(79)], &[]);
        assert_eq!(r.is_ok(), taken, "a Date {}s after the clock: {r:?}", date - now);
        if !taken {
            assert!(r.unwrap_err().contains("Custom(3)"));
        }
    }
    assert_eq!(u64::from_le_bytes(w.data(&consumer)[L::PRICE_DATE..L::PRICE_DATE + 8].try_into().unwrap()), now);

    // Close: by the admin only, once the request settled; the residue to the consumer's token
    // account, the rent to the admin who paid it when asking (not stranded in the consumer).
    let close_ix = |caller: Address, payer: Address| Instruction {
        program_id: consumer_prog,
        accounts: vec![
            AccountMeta::new_readonly(caller, true),
            m(consumer, false),
            m(req, true),
            m(pdas.escrow(&req), true),
            m(consumer_token, true),
            m(dregg_mint(), false),
            m(token_2022(), false),
            m(payer, true),
            m(sol_program, false),
        ],
        data: vec![3u8],
    };
    assert!(w.send("consumer_close", &[close_ix(p, p)], &[]).is_err(), "not settled yet");
    w.svm.warp_to_slot(w.release_end(&req) + 1);
    w.send("settle", &[w.ix.settle(req, set, w.prover_token, consumer_token, w.seat_token)], &[]).unwrap();
    w.send("close_buffer", &[w.ix.close_buffer(req, w.prover.pubkey())], &[]).unwrap();
    assert!(w.send_signed_v0("consumer_close", &[close_ix(stranger.pubkey(), p)], &stranger).is_err(), "only the admin closes");
    assert!(w.send("consumer_close", &[close_ix(p, stranger.pubkey())], &[]).is_err(), "the rent goes to whoever paid it");
    let rent = w.lamports(&req) + w.lamports(&pdas.escrow(&req));
    let before = w.lamports(&p);
    w.send("consumer_close", &[close_ix(p, p)], &[]).unwrap();
    assert_eq!(w.lamports(&req), 0);
    assert_eq!(w.lamports(&p) + tx_fee(1), before + rent, "the admin's rent is back");
}

/// A request is closed by its requester at once after settlement (anyone else only after
/// `CLOSE_GRACE`), and its rent goes to the account that paid it at creation, not to the
/// requester (who may be a program that cannot spend it).
#[test]
fn a_request_closes_after_settlement_and_its_rent_goes_to_its_payer() {
    let mut w = World::new();
    let req = w.create_request(90, &price_query());
    let r = w.requester.insecure_clone();
    let (payer, rt) = (w.payer.pubkey(), w.requester_token);
    let close = |w: &mut World, to: Address| w.send("close", &[w.ix.close_request(r.pubkey(), req, rt, to)], &[&r]);
    assert!(close(&mut w, payer).is_err(), "not settled");
    // Expire it uncommitted (past the deadline) and settle.
    w.svm.warp_to_slot(w.now().0 + DEADLINE_IN + 1);
    w.settle(req).unwrap();
    assert!(close(&mut w, r.pubkey()).is_err(), "the rent is not the requester's");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let e = w.send("close", &[w.ix.close_request(stranger.pubkey(), req, rt, payer)], &[&stranger]).unwrap_err();
    assert!(e.contains("Custom(13)"), "a stranger, inside the close grace: {e}");
    let rent = w.lamports(&req) + w.lamports(&w.ix.pdas.escrow(&req));
    let before = w.lamports(&payer);
    close(&mut w, payer).unwrap();
    assert_eq!(w.lamports(&payer) + tx_fee(2), before + rent);
}

/// Review 3.4: the workers are paid whatever became of the requester's token account. With nothing
/// owed to the requester its account is not read; a refund its account cannot take (closed, or one
/// that is not the requester's) stays in the escrow, and `CloseRequest` delivers it once the
/// requester has an account that takes it.
#[test]
fn the_workers_are_paid_without_the_requesters_token_account() {
    let mut w = World::new();
    let gone = Address::new_unique();
    // Fulfilled: nothing owed to the requester, whose account does not exist.
    let req = happy(&mut w, 97, &canned::Spec::new(&http("{\"data\":{\"price\":7}}")));
    let (bp, bs) = (w.balance(&w.prover_token), w.earned());
    w.settle_with(req, gone).unwrap();
    assert_eq!((w.balance(&w.prover_token) - bp, w.earned() - bs), (PROVER_FEE, SEAT_FEE));
    // No answer: the seat is paid; the requester's refund (the prover fee and its share) waits in
    // the escrow, here because the requester closed its account.
    let (q, tpl) = (price_query().encode(), template_bytes());
    let req = w
        .create_claimed(&pqtlsn_sol_wire::ix::CreateRequest { prover_pay: rq::PAY_ON_MATCH, ..w.pool_terms(98, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) })
        .unwrap();
    let sats = [0x98; 32];
    let s = canned::session(
        &w.context(req),
        sats,
        [98; 32],
        canned::records(&canned::Spec::new(b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n"), &sats),
    );
    w.commit(req, &s).unwrap();
    w.release(req, &s, 98).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::UNANSWERED);
    let rt = w.requester_token;
    let saved = w.svm.get_account(&rt).unwrap();
    w.svm.set_account(rt, Account::default()).unwrap();
    let bs = w.earned();
    w.settle(req).unwrap();
    assert_eq!(w.earned() - bs, SEAT_FEE, "the seat is paid");
    let escrow = w.ix.pdas.escrow(&req);
    assert_eq!(w.balance(&escrow), PROVER_FEE + BUILDER_ON_PROVER, "the refund waits");
    // A token account of someone else's is not the requester's either: the refund stays.
    let p = w.prover.insecure_clone();
    w.send("close_buffer", &[w.ix.close_buffer_to(req, w.buffer_of(req), p.pubkey())], &[]).unwrap();
    let r = w.requester.insecure_clone();
    let (payer, other) = (w.payer.pubkey(), w.prover_token);
    assert!(w.send("close", &[w.ix.close_request(r.pubkey(), req, other, payer)], &[&r]).is_err(), "the residue to another's account");
    assert!(w.send("close", &[w.ix.close_request(r.pubkey(), req, rt, payer)], &[&r]).is_err(), "the requester's account is gone");
    // The requester has an account again: the close delivers the refund.
    w.svm.set_account(rt, saved).unwrap();
    let br = w.balance(&rt);
    w.send("close", &[w.ix.close_request(r.pubkey(), req, rt, payer)], &[&r]).unwrap();
    assert_eq!(w.balance(&rt) - br, PROVER_FEE + BUILDER_ON_PROVER);
    assert_eq!(w.lamports(&escrow), 0);
}

/// Review 2.3: a seat's owner closes it whenever it chooses; requests others created naming it hold
/// nothing up. The tombstone keeps the owner: a request the seat released before the close settles
/// as usual, its seat fee to the owner. A committed request whose seat closed is never released and
/// expires with every amount back; a request created after the close is refused.
#[test]
fn a_seat_closes_at_once_and_what_named_it_settles_or_expires() {
    use pqtlsn_sol_wire::account::seat as st;
    let mut w = World::new();
    let owner = w.seat_owner.insecure_clone();
    let close = |w: &mut World, k: &Keypair| {
        let ix = w.ix.close_seat(k.pubkey(), w.seat);
        w.send("close_seat", &[ix], &[k])
    };
    // Released and concluded, not settled; committed, not released; open, never claimed.
    let done = happy(&mut w, 91, &canned::Spec::new(&http("{\"data\":{\"price\":9}}")));
    let waiting = w.create_request(93, &price_query());
    let sats = [0x93; 32];
    let s = canned::session(&w.context(waiting), sats, [93; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":9}}")), &sats));
    w.commit(waiting, &s).unwrap();
    let (q, tpl) = (price_query().encode(), template_bytes());
    let unclaimed = w.create(&w.pool_terms(94, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)).unwrap();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(close(&mut w, &stranger).is_err(), "only the owner");
    let rent = w.lamports(&w.seat);
    let before = w.lamports(&owner.pubkey());
    close(&mut w, &owner).unwrap();
    // The tombstone: the magic and the owner, its rent kept; the rest comes back at once.
    let tomb = w.lamports(&w.seat);
    let d = w.data(&w.seat);
    assert_eq!((d.len(), &d[..8], &d[st::CLOSED_OWNER..]), (st::CLOSED_LEN, &st::CLOSED_MAGIC[..], &owner.pubkey().to_bytes()[..]));
    assert_eq!(w.lamports(&owner.pubkey()), before + rent - tomb);
    // The release that landed before the close is paid to the owner the tombstone keeps.
    w.settle(done).unwrap();
    assert_eq!(w.earned(), SEAT_FEE);
    // The committed request is never released now, and expires with everything back.
    assert!(w.release(waiting, &s, 95).is_err(), "a closed seat releases nothing");
    let br = w.balance(&w.requester_token);
    w.settle_late(waiting).unwrap();
    assert_eq!(w.data(&waiting)[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_SEAT_SILENT.to_le_bytes());
    assert_eq!((w.balance(&w.requester_token) - br, w.earned()), (ESCROWED, SEAT_FEE));
    // The open one may still be claimed, but nothing it commits is released; at its deadline it
    // expires as any unreleased request does.
    w.svm.warp_to_slot(u64::from_le_bytes(w.data(&unclaimed)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap()) + 1);
    let br = w.balance(&w.requester_token);
    w.settle(unclaimed).unwrap();
    assert_eq!(w.balance(&w.requester_token) - br, ESCROWED);
    // Nothing new names it.
    assert!(w.create_self(96, &price_query()).is_err());
    assert!(close(&mut w, &owner).is_err(), "closed once");
}

/// Design row 5 (mode A, D4): a requester that is its own prover creates its request claimed by
/// itself, with no prover fee, named prover or claim window. Nobody claims it, only it commits, and
/// settlement pays the seat and nothing else.
#[test]
fn a_self_proving_request_commits_without_a_claim_and_pays_only_the_seat() {
    let mut w = World::new();
    let q = price_query().encode();
    // Terms that do not fit the mode are refused.
    for (what, f) in [
        ("a prover fee", &(|t: &mut pqtlsn_sol_wire::ix::CreateRequest| t.prover_fee = 1) as &dyn Fn(&mut pqtlsn_sol_wire::ix::CreateRequest)),
        ("a named prover", &|t| t.prover = [7; 32]),
        ("a claim window", &|t| t.claim_window = 1),
        ("a prover paid only on a match", &|t| t.prover_pay = rq::PAY_ON_MATCH),
    ] {
        let mut t = pqtlsn_sol_wire::ix::CreateRequest {
            prover_fee: 0,
            claim_window: 0,
            mode: rq::MODE_SELF,
            shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
            disclosure: pqtlsn_sol_wire::account::request::DISCLOSE_FULL,
            fact_policy: [0; pqtlsn_sol_wire::account::request::FACT_POLICY_LEN],
            ..w.pool_terms(1, &q, &[], DEADLINE_IN, 0)
        };
        f(&mut t);
        let e = w.create(&t).unwrap_err();
        assert!(e.contains("Custom(24)"), "{what}: {e}");
    }
    let br = w.balance(&w.requester_token);
    let req = w.create_self(100, &price_query()).unwrap();
    assert_eq!(br - w.balance(&w.requester_token), SEAT_FEE + BUILDER_ON_SEAT, "the seat fee and its builders' share only");
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::MODE]), (rq::CLAIMED, rq::MODE_SELF));
    assert_eq!(d[rq::SUBMITTER..rq::SUBMITTER + 32], w.requester.pubkey().to_bytes());
    assert_eq!(rq::template_bytes(&d), Some(&[][..]), "mode A may keep its template to itself");
    let p = w.prover.insecure_clone();
    assert!(w.send("claim", &[w.ix.claim(p.pubkey(), req)], &[&p]).is_err(), "a claim on it");
    let sats = [0x64; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats);
    // Another key's session and commitment: refused.
    let s = canned::session(&w.context(req), sats, [100; 32], records.clone());
    assert!(w.commit(req, &s).is_err(), "a commit by any other key");
    let mut ctx = w.context(req);
    ctx.submitter = w.requester.pubkey().to_bytes();
    let s = canned::session(&ctx, sats, [100; 32], records);
    let r = w.requester.insecure_clone();
    w.commit_by(req, &s, &r).unwrap();
    w.release(req, &s, 300).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let (bp, br, bb) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.built());
    w.settle(req).unwrap();
    assert_eq!(w.balance(&w.prover_token), bp, "no prover fee: the requester is the prover");
    assert_eq!(w.balance(&w.requester_token), br, "nothing back: the seat released");
    assert_eq!(w.earned(), SEAT_FEE);
    assert_eq!(w.built() - bb, BUILDER_ON_SEAT, "the builders' share of the seat fee");
    // Uncommitted by the deadline: no reopening (nobody else may prove it), every fee back.
    let req = w.create_self(101, &price_query()).unwrap();
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.settle(req).is_err(), "no claim window to lapse: only the deadline ends it");
    w.svm.warp_to_slot(w.now().0 + DEADLINE_IN);
    let (br, bb) = (w.balance(&w.requester_token), w.built());
    w.settle(req).unwrap();
    assert_eq!(w.data(&req)[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_UNCOMMITTED.to_le_bytes());
    assert_eq!(w.balance(&w.requester_token) - br, SEAT_FEE + BUILDER_ON_SEAT);
    assert_eq!(w.built(), bb, "expired: the builders are paid nothing");
}

/// Design row 6: a pool request stores the template's bytes, and the program recomputes the digest
/// the statement must carry from them: bytes that do not hash to it are refused at creation, and a
/// pool request without them is refused (a pool prover could not learn the request).
#[test]
fn template_bytes_are_stored_under_the_digest_the_program_recomputes() {
    let mut w = World::new();
    let q = price_query().encode();
    let mut tpl = template_bytes();
    let n = tpl.len();
    tpl[n - 10] ^= 1;
    let e = w.create(&w.pool_terms(110, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)).unwrap_err();
    assert!(e.contains("Custom(23)"), "one byte off the digest: {e}");
    let e = w.create(&w.pool_terms(110, &q, &[], DEADLINE_IN, CLAIM_WINDOW)).unwrap_err();
    assert!(e.contains("Custom(24)"), "a pool request with no template bytes: {e}");
    let tpl = template_bytes();
    let req = w.create(&w.pool_terms(110, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)).unwrap();
    let d = w.data(&req);
    assert_eq!(rq::template_bytes(&d), Some(&tpl[..]));
    assert_eq!(d[rq::TEMPLATE..rq::TEMPLATE + 32], digest::template_digest(&Keccak256, &tpl));
    assert_eq!(d.len(), pqtlsn_sol_program::tail::len(1) + tpl.len(), "the account carries the bytes at its end");
}

/// The seat account names the seat's ML-DSA-87 link key, the one key a prover of a request naming
/// the seat runs its session with (the whole-system read's F1: before, a prover took the key from
/// the far end's hello). `CreateSeat` writes what its owner signed; another link key is another
/// address; the bytes `CreateSeat` carried before the link key are refused. A seat of the layout
/// before it names no link key: it is no seat to any instruction but its owner's close.
#[test]
fn a_seat_account_names_its_link_key_and_a_seat_without_one_only_closes() {
    use pqtlsn_sol_wire::account::seat as st;
    let mut w = World::new();
    let owner = w.seat_owner.insecure_clone();
    assert_eq!(w.data(&w.seat).len(), st::LEN);
    assert_eq!(st::link_key(&w.data(&w.seat)), Some(LINK_KEY));
    let other = [0x2d; 32];
    assert_ne!(w.ix.pdas.seat(&owner.pubkey(), &GENESIS, &seat_key().public_key(), SEAT_EXPIRY, &other), w.seat, "another link key, another seat");
    let mut short = w.ix.create_seat(owner.pubkey(), &GENESIS, &other_key().public_key(), SEAT_EXPIRY, &other);
    short.data.truncate(1 + 80);
    assert!(w.send("no_link_key", &[short], &[&owner]).is_err());
    // The retired layout, as a program before this one left it.
    let retired = Keypair::new().pubkey();
    let mut old = vec![0u8; st::RETIRED_LEN];
    old[..8].copy_from_slice(&st::RETIRED_MAGIC);
    old[st::OWNER..st::OWNER + 32].copy_from_slice(owner.pubkey().as_ref());
    old[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&SEAT_EXPIRY.to_le_bytes());
    w.svm.set_account(retired, Account { lamports: 10_000_000, data: old, owner: w.program, executable: false, rent_epoch: 0 }).unwrap();
    assert_eq!(st::link_key(&w.data(&retired)), None);
    assert_eq!(st::owner(&w.data(&retired)), Some(owner.pubkey().to_bytes()));
    assert!(w.send("expire_retired", &[w.ix.expire_seat(owner.pubkey(), retired)], &[&owner]).is_err(), "not a seat");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(w.send("close_by_stranger", &[w.ix.close_seat(stranger.pubkey(), retired)], &[&stranger]).is_err());
    let before = w.lamports(&owner.pubkey());
    w.send("close_retired", &[w.ix.close_seat(owner.pubkey(), retired)], &[&owner]).unwrap();
    assert_eq!(w.data(&retired)[..8], st::CLOSED_MAGIC);
    assert_eq!(w.lamports(&owner.pubkey()), before + 10_000_000 - w.lamports(&retired), "its rent, less the tombstone's, back");
}

/// A seat's address names its contents (public-data incentives study, 4.4): an owner that
/// closes an idle seat cannot put another key behind the address a consumer pinned, nor bring the
/// same contents back (which would undo its rotations); and nobody creates a seat in another's
/// name.
#[test]
fn a_closed_seat_cannot_come_back_at_its_address() {
    use pqtlsn_sol_wire::account::seat as st;
    let mut w = World::new();
    let owner = w.seat_owner.insecure_clone();
    let pinned = w.seat;
    let rent = w.lamports(&pinned);
    let before = w.lamports(&owner.pubkey());
    w.send("close_seat", &[w.ix.close_seat(owner.pubkey(), pinned)], &[&owner]).unwrap();
    // A tombstone stays: the magic and the owner, its rent kept, the rest back to the owner.
    assert_eq!(w.data(&pinned)[..8], st::CLOSED_MAGIC);
    assert_eq!(st::owner(&w.data(&pinned)), Some(owner.pubkey().to_bytes()));
    let tomb = w.lamports(&pinned);
    assert!(tomb > 0);
    assert_eq!(w.lamports(&owner.pubkey()), before + rent - tomb);
    // Another key: another address, never the pinned one.
    let pk = other_key().public_key();
    assert_ne!(w.ix.pdas.seat(&owner.pubkey(), &GENESIS, &pk, SEAT_EXPIRY, &LINK_KEY), pinned);
    w.send("create_seat", &[w.ix.create_seat(owner.pubkey(), &GENESIS, &pk, SEAT_EXPIRY, &LINK_KEY)], &[&owner]).unwrap();
    // Another key under the pinned address, through the new tag or the retired ones: refused.
    let mut forged = w.ix.create_seat(owner.pubkey(), &GENESIS, &pk, SEAT_EXPIRY + 1, &LINK_KEY);
    forged.accounts[1].pubkey = pinned;
    assert!(w.send("forged_address", &[forged.clone()], &[&owner]).is_err());
    for tag in [3u8, 27] {
        let mut old = forged.clone();
        old.data[0] = tag;
        assert!(w.send("retired_tag", &[old], &[&owner]).is_err(), "tag {tag}");
    }
    // The same contents again: the address is taken by the tombstone.
    let same = w.ix.create_seat(owner.pubkey(), &GENESIS, &seat_key().public_key(), SEAT_EXPIRY, &LINK_KEY);
    assert!(w.send("same_contents", &[same], &[&owner]).is_err());
    assert_eq!(w.data(&pinned)[..8], st::CLOSED_MAGIC);
    // A seat in the owner's name, not signed by the owner: refused.
    let mut unsigned = w.ix.create_seat(owner.pubkey(), &GENESIS, &pk, SEAT_EXPIRY + 2, &LINK_KEY);
    unsigned.accounts[0] = AccountMeta::new(owner.pubkey(), false);
    assert!(w.send("unsigned", &[unsigned], &[]).is_err());
    // A request naming the closed seat is refused.
    assert!(w.create_self(92, &price_query()).is_err());
}

/// Kimi money F1: a buffer's address is known as soon as its request is claimed, and anyone may
/// send lamports to it first (at least the rent of an empty account, which a new account must
/// hold). `CreateAccountWithSeed` refuses an address holding any, which held the request until its
/// deadline; the stock creation (a transfer of the rent and `AllocateWithSeed`) takes the address
/// as it finds it, and the gift stays in the buffer, the submitter's at `CloseBuffer`.
#[test]
fn lamports_sent_to_a_buffer_before_it_exists_do_not_stop_the_commit() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":7}}"));
    let p = w.prover.insecure_clone();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    let least = w.svm.minimum_balance_for_rent_exemption(0);
    for (nonce, gift) in [(311u64, least), (312, 1_000_000_000)] {
        let req = w.create_request(nonce, &price_query());
        let sats = [nonce as u8; 32];
        let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&spec, &sats));
        let buf = s.buffer();
        let at = w.ix.pdas.buffer(&p.pubkey(), &req);
        let mut d = 2u32.to_le_bytes().to_vec();
        d.extend(gift.to_le_bytes());
        let to = vec![AccountMeta::new(stranger.pubkey(), true), AccountMeta::new(at, false)];
        w.send("prefund", &[Instruction { program_id: pqtlsn_sol_client::SYSTEM, accounts: to, data: d }], &[&stranger]).unwrap();
        // What the client sent before: `CreateAccountWithSeed`, refused on a funded address.
        let rent = w.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + buf.len());
        let seed = pqtlsn_sol_client::buffer_seed(&req);
        let mut d = 3u32.to_le_bytes().to_vec();
        d.extend(p.pubkey().as_ref());
        d.extend((seed.len() as u64).to_le_bytes());
        d.extend(seed.as_bytes());
        d.extend(rent.to_le_bytes());
        d.extend(((rq::BUFFER_HEAD + buf.len()) as u64).to_le_bytes());
        d.extend(w.ix.pdas.program.as_ref());
        let to = vec![AccountMeta::new(p.pubkey(), true), AccountMeta::new(at, false)];
        let old = Instruction { program_id: pqtlsn_sol_client::SYSTEM, accounts: to, data: d };
        let commit = w.ix.commit(p.pubkey(), req, w.seat, &s.statement.to_bytes(), buf.len() as u32);
        let e = w.send("create_with_seed_and_commit", &[old, commit], &[&p]).unwrap_err();
        assert!(e.contains("AccountAlreadyInUse") || e.contains("already in use"), "gift {gift}: {e}");
        w.commit_by(req, &s, &p).unwrap();
        assert_eq!(w.state(&req), rq::COMMITTED, "gift {gift}: committed and sealed");
        assert_eq!(w.buffer_of(req), at);
        let acct = w.svm.get_account(&at).unwrap();
        assert_eq!((acct.owner, acct.data.len()), (w.ix.pdas.program, rq::BUFFER_HEAD + buf.len()));
        assert_eq!(acct.lamports, rent + gift, "gift {gift}: the submitter's rent and the gift");
    }
}

/// A buffer is claimed only by a request it was made for: `Commit` takes only the account at
/// `create_with_seed(submitter, buffer_seed(request), program)`, so a buffer its prover created in
/// a transaction of its own cannot be claimed by another request's commitment (whose submitter
/// would then get its rent at `CloseBuffer`).
#[test]
fn a_buffer_made_for_one_request_cannot_be_claimed_by_another() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":7}}"));
    // The victim: a pool request the prover claimed, its buffer created on its own.
    let victim = w.create_request(301, &price_query());
    let sats = [0x31; 32];
    let s = canned::session(&w.context(victim), sats, [0x31; 32], canned::records(&spec, &sats));
    let buf = s.buffer();
    let p = w.prover.insecure_clone();
    let create = w.create_buffer(victim, buf.len(), &p);
    w.send("create_buffer", &create, &[&p]).unwrap();
    let victims_buffer = w.ix.pdas.buffer(&p.pubkey(), &victim);
    // The attacker: its own self-proving request, committed with the victim's buffer.
    let attacker = w.requester.insecure_clone();
    let theirs = w.create_self(302, &price_query()).unwrap();
    let ctx = canned::Context { submitter: attacker.pubkey().to_bytes(), ..w.context(theirs) };
    let sa = canned::session(&ctx, [0x32; 32], [0x32; 32], canned::records(&spec, &[0x32; 32]));
    let mut ix = w.ix.commit(attacker.pubkey(), theirs, w.seat, &sa.statement.to_bytes(), buf.len() as u32);
    ix.accounts[3].pubkey = victims_buffer;
    assert!(w.send("commit_foreign_buffer", &[ix], &[&attacker]).is_err(), "another request's buffer");
    assert_eq!(w.data(&victims_buffer)[..32], [0u8; 32]);
    // The victim commits with it, uploads and seals.
    let ix = w.ix.commit(p.pubkey(), victim, w.seat, &s.statement.to_bytes(), buf.len() as u32);
    w.send("commit", &[ix], &[&p]).unwrap();
    w.upload(victim, &buf, &p).unwrap();
    w.seal(victim, &s, &p).unwrap();
    assert_eq!(w.buffer_of(victim), victims_buffer);
}

/// The outcome table's "pool claim lapsed, nothing sealed": a prover that commits and starts an
/// upload but does not seal within its claim window reopens the request like one that never
/// committed (the request OPEN again with no buffer), its partial buffer's rent
/// goes back to it (anyone closes the orphan), and a second prover fulfils the request.
#[test]
fn a_claim_that_lapses_unsealed_reopens_and_its_buffer_goes_back() {
    let mut w = World::new();
    let req = w.create_request(70, &price_query());
    let sats = [0x70; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":3}}")), &sats);
    let s = canned::session(&w.context(req), sats, [70; 32], records.clone());
    let p = w.prover.insecure_clone();
    let buf = s.buffer();
    let ix = w.ix.commit(p.pubkey(), req, w.seat, &s.statement.to_bytes(), buf.len() as u32);
    w.send("commit", &w.with_buffer(req, buf.len(), &p, ix), &[&p]).unwrap();
    w.send_paid("write", &[w.ix.write(p.pubkey(), req, 0, &buf[..22])], &p, &[]).unwrap();
    let orphan = w.buffer_of(req);
    assert!(w.settle(req).is_err(), "inside the window");
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert!(w.seal(req, &s, &p).is_err(), "seal after the window");
    let bp = w.balance(&w.prover_token);
    w.settle(req).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED]), (rq::OPEN, 0), "reopened");
    assert_eq!(d[rq::SUBMITTER..rq::SUBMITTER + 32], [0; 32]);
    assert_eq!(d[rq::BUFFER..rq::BUFFER + 32], [0; 32]);
    assert_eq!(w.u32_at(&req, rq::BUFFER_LEN), 0);
    assert_eq!(d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32], [0; 32]);
    assert_eq!(w.balance(&w.prover_token), bp, "nothing moved");
    assert_eq!(d[rq::PAD_COMMIT..rq::PAD_COMMIT + 32], [0; 32], "the next claimant commits afresh");
    // The orphaned buffer: to its creator only, closed by anyone, at once.
    let stranger = Keypair::new();
    assert!(w.send("close_orphan_to_stranger", &[w.ix.close_buffer_to(req, orphan, stranger.pubkey())], &[]).is_err());
    let (rent, before) = (w.lamports(&orphan), w.lamports(&p.pubkey()));
    w.send("close_orphan", &[w.ix.close_buffer_to(req, orphan, p.pubkey())], &[]).unwrap();
    assert_eq!(w.lamports(&orphan), 0);
    assert_eq!(w.lamports(&p.pubkey()), before + rent);
    // The same prover claims again and fulfils, its buffer at the same address made anew.
    w.send("claim", &[w.ix.claim(p.pubkey(), req)], &[&p]).unwrap();
    w.svm.warp_to_slot(w.now().0 + 1);
    let s2 = canned::session(&w.context(req), sats, [71; 32], records);
    w.commit(req, &s2).unwrap();
    w.release(req, &s2, 71).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// Review 2.1: a claim that lapsed unsealed needs nobody's `Settle`: the next `Claim` reopens the
/// request and takes it in one instruction (inside the claim window it is still the first
/// claimant's, and past the deadline nobody's). A named prover's lapsed request goes back only to
/// that prover.
#[test]
fn a_claim_on_a_lapsed_claim_reopens_and_takes_it_at_once() {
    let mut w = World::new();
    let req = w.create_request(75, &price_query());
    let second = Keypair::new();
    w.svm.airdrop(&second.pubkey(), 1_000_000_000).unwrap();
    let e = w.send("claim", &[w.ix.claim(second.pubkey(), req)], &[&second]).unwrap_err();
    assert!(e.contains("Custom(1)"), "the first claim's window is still open: {e}");
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    assert_eq!(w.state(&req), rq::CLAIMED, "lapsed, nobody reopened it");
    w.send("claim", &[w.ix.claim(second.pubkey(), req)], &[&second]).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED]), (rq::CLAIMED, 0));
    assert_eq!(d[rq::SUBMITTER..rq::SUBMITTER + 32], second.pubkey().to_bytes());
    assert_eq!(u64::from_le_bytes(d[rq::CLAIM_SLOT..rq::CLAIM_SLOT + 8].try_into().unwrap()), w.now().0);
    assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), ESCROWED, "nothing moved");
    // The new claimant commits and fulfils; the lapsed one no longer can.
    let sats = [0x75; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats);
    let mut ctx = w.context(req);
    ctx.submitter = second.pubkey().to_bytes();
    let s = canned::session(&ctx, sats, [75; 32], records);
    assert!(w.commit(req, &s).is_err(), "the lapsed claimant");
    w.commit_by(req, &s, &second).unwrap();
    w.release(req, &s, 75).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);

    // Lapsed past the deadline: no claim takes it; it expires.
    let late = w.create_request_with(76, &price_query(), 50, 10);
    w.svm.warp_to_slot(w.now().0 + 51);
    let e = w.send("claim", &[w.ix.claim(second.pubkey(), late)], &[&second]).unwrap_err();
    assert!(e.contains("Custom(1)"), "past the deadline, a lapsed claim is not open: {e}");

    // A named prover's lapsed request: another key cannot take it; the named one claims again.
    let (q, tpl) = (price_query().encode(), template_bytes());
    let p = w.prover.insecure_clone();
    let named = w
        .create_claimed(&pqtlsn_sol_wire::ix::CreateRequest {
            prover: p.pubkey().to_bytes(),
            ..w.pool_terms(77, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)
        })
        .unwrap();
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    let e = w.send("claim", &[w.ix.claim(second.pubkey(), named)], &[&second]).unwrap_err();
    assert!(e.contains("Custom(27)"), "{e}");
    assert_eq!(w.state(&named), rq::CLAIMED, "a refused claim reopens nothing");
    w.send("claim", &[w.ix.claim(p.pubkey(), named)], &[&p]).unwrap();
    assert_eq!(u64::from_le_bytes(w.data(&named)[rq::CLAIM_SLOT..rq::CLAIM_SLOT + 8].try_into().unwrap()), w.now().0);
}

/// A pool request asking `queries` of one response, claimed by the world's prover.
fn create_multi(w: &mut World, nonce: u64, queries: &[Query]) -> Result<Address, String> {
    let qs: Vec<u8> = queries.iter().flat_map(|q| q.encode()).collect();
    let tpl = template_bytes();
    let req = w.create(&w.pool_terms(nonce, &qs, &tpl, DEADLINE_IN, CLAIM_WINDOW))?;
    let p = w.prover.insecure_clone();
    w.send("claim", &[w.ix.claim(p.pubkey(), req)], &[&p]).unwrap();
    Ok(req)
}

/// Study §6.4 I5 and I3: a request asks up to eight queries of one response. Every query's result
/// is set (query 0's in the head, the others' in rows); the request is FULFILLED only when every
/// query matched, else UNANSWERED naming the first that did not. Either way the server's `Date` is
/// recorded, so an UNANSWERED request is evidence that, as of that date, the server returned no
/// such value. Nine queries, none, or a cut query are refused at creation.
#[test]
fn up_to_eight_queries_and_the_date_of_an_unanswered_one() {
    use pqtlsn_sol_wire::account::{answer, result};
    let mut w = World::new();
    // Eight queries are 1,568 bytes of instruction data: a v1 transaction (4,096 B) carries them.
    w.v1 = true;
    let price = price_query();
    let symbol =
        Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"symbol")], pqtlsn_sol_extract::TYPE_STRING, 1 << 20, false).unwrap();
    let missing = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"nope")], TYPE_NUMBER, 1 << 20, false).unwrap();
    let date = pqtlsn_sol_extract::parse_imf_fixdate(b"Wed, 09 Dec 2026 07:00:00 GMT").unwrap();
    let run = |w: &mut World, nonce: u64, queries: &[Query]| -> Address {
        let req = create_multi(w, nonce, queries).unwrap();
        let sats = [nonce as u8; 32];
        let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(&http(&body_of(400))), &sats));
        w.commit(req, &s).unwrap();
        w.release(req, &s, 200 + nonce as u32).unwrap();
        w.open(req).unwrap();
        req
    };

    // Three queries, the third without a match: UNANSWERED at query 2, the Date recorded, the
    // first two values set.
    let req = run(&mut w, 120, &[price, symbol, missing]);
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::UNANSWERED);
    assert_eq!(d[rq::N_QUERIES], 3);
    assert_eq!(d[rq::RESULT_QUERY], 2);
    assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), 48, "target not found");
    assert_eq!(u64::from_le_bytes(d[rq::RESULT_DATE..rq::RESULT_DATE + 8].try_into().unwrap()), date, "the Date of an unanswered request");
    assert!(answer(&d).is_none(), "not every query matched");
    // The matched rows of an UNANSWERED request are not values; the negative is query 2's.
    assert!((0..3).all(|k| result(&d, k).is_none()), "no result read from an UNANSWERED request");
    let n = pqtlsn_sol_wire::account::negative(&d).unwrap();
    assert_eq!((n.query, n.kind, n.date_unix), (2, pqtlsn_sol_wire::account::NegativeKind::Absent, date));

    // Eight that all match: FULFILLED, every value set, `answer` reads query 0.
    let eight = [price, symbol, price, symbol, price, symbol, price, symbol];
    let req = run(&mut w, 121, &eight);
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::FULFILLED);
    let a = answer(&d).unwrap();
    assert_eq!((a.n_queries, a.value, a.date_unix), (8, &b"0.0421"[..], date));
    for k in 0..8 {
        let r = result(&d, k).unwrap();
        assert_eq!((r.code, r.value), (0, if k % 2 == 0 { &b"0.0421"[..] } else { &b"DREGG"[..] }), "query {k}");
    }
    w.settle_late(req).unwrap();

    // One query: the layout of a single-query request, its value where it always was.
    let req = run(&mut w, 122, &[price]);
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::N_QUERIES]), (rq::FULFILLED, 1));
    assert_eq!(d.len(), pqtlsn_sol_program::tail::len(1) + template_bytes().len());

    // Refused at creation: none, nine, a cut query, an invalid one among valid ones.
    let nine = [price; 9];
    assert!(create_multi(&mut w, 123, &nine).is_err(), "nine queries");
    let tpl = template_bytes();
    let none = w.pool_terms(124, &[], &tpl, DEADLINE_IN, CLAIM_WINDOW);
    assert!(w.create(&none).is_err(), "no query");
    let cut: Vec<u8> = [price.encode().to_vec(), price.encode()[..100].to_vec()].concat();
    let cut = w.pool_terms(125, &cut, &tpl, DEADLINE_IN, CLAIM_WINDOW);
    assert!(w.create(&cut).is_err(), "a cut query");
    let mut bad = symbol.encode();
    bad[36] = 7; // require_date must be 0 or 1
    let bad: Vec<u8> = [price.encode().to_vec(), bad.to_vec()].concat();
    let bad = w.pool_terms(126, &bad, &tpl, DEADLINE_IN, CLAIM_WINDOW);
    assert!(w.create(&bad).is_err(), "an invalid second query");
}

/// What eight queries cost to open against one: the 16.5 kB fixture opened under the client's
/// per-query budget ([`pqtlsn_sol_client::open_budget`]); every transaction stays under the
/// compute limit.
#[test]
fn opening_eight_queries_fits_each_transaction_and_is_measured() {
    let symbol =
        Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"symbol")], pqtlsn_sol_extract::TYPE_STRING, 1 << 20, false).unwrap();
    let mut rows = Vec::new();
    for n in [1usize, 2, 4, 8] {
        let mut w = World::new();
        w.v1 = true;
        let queries: Vec<Query> = (0..n).map(|k| if k % 2 == 0 { price_query() } else { symbol }).collect();
        let req = create_multi(&mut w, 130, &queries).unwrap();
        let sats = [0x13; 32];
        let s = canned::session(&w.context(req), sats, [0x13; 32], canned::records(&canned::Spec::new(&http(&body_of(16_500))), &sats));
        w.commit(req, &s).unwrap();
        w.release(req, &s, 300).unwrap();
        let (mut txs, mut total, mut most) = (0, 0u64, 0u64);
        while w.state(&req) == rq::RELEASED {
            let ix = w.ix.open(w.payer.pubkey(), req, w.buffer_of(req), pqtlsn_sol_client::open_budget(n));
            let cu = w.send("open", &[ix], &[]).unwrap();
            (txs, total, most) = (txs + 1, total + cu, most.max(cu));
            assert!(txs < 64);
        }
        assert_eq!(w.state(&req), rq::FULFILLED);
        let rent = w.lamports(&req);
        rows.push(format!("{n} queries: {txs} open tx, {total} CU, max {most} CU/tx, request account {} B, rent {rent}", w.data(&req).len()));
        assert!(most <= 1_400_000);
    }
    eprintln!("{}", rows.join("\n"));
}

/// A request with the given policy that the world's prover commits: a pool request it claimed
/// under the joint shape, and under a tail shape (mode A only) a self-proving request of its own.
fn create_with_policy(w: &mut World, nonce: u64, shape: u8, disclosure: u8, fact_policy: [u8; 34]) -> Result<Address, String> {
    create_with_queries(w, nonce, shape, disclosure, fact_policy, &price_query().encode())
}

/// [`create_with_policy`] with the given queries (their encodings, concatenated).
fn create_with_queries(w: &mut World, nonce: u64, shape: u8, disclosure: u8, fact_policy: [u8; 34], q: &[u8]) -> Result<Address, String> {
    let tpl = template_bytes();
    let p = w.prover.insecure_clone();
    // A pool request is joint and discloses the response; a tail or a fact is self-proving (the
    // world's prover is then its own requester).
    if shape == rq::SHAPE_JOINT && disclosure == rq::DISCLOSE_FULL {
        let terms = pqtlsn_sol_wire::ix::CreateRequest { shape, disclosure, fact_policy, ..w.pool_terms(nonce, q, &tpl, DEADLINE_IN, CLAIM_WINDOW) };
        let req = w.create(&terms)?;
        w.send("claim", &[w.ix.claim(p.pubkey(), req)], &[&p]).unwrap();
        return Ok(req);
    }
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        prover_fee: 0,
        claim_window: 0,
        mode: rq::MODE_SELF,
        shape,
        disclosure,
        fact_policy,
        ..w.pool_terms(nonce, q, &tpl, DEADLINE_IN, 0)
    };
    let ix = w.ix.create_request(w.payer.pubkey(), p.pubkey(), w.prover_token, w.seat, &terms);
    w.send("create_request", &[ix], &[&p])?;
    Ok(w.ix.pdas.request(&p.pubkey(), nonce))
}

/// Item 3: the request's policy (how it is sent, what is disclosed) is fixed at creation, read
/// back by `account::answer`, and checked at `Commit` against the statement: its split must be
/// one the shape allows and the combination one the table has (`pqtlsn_sol_wire::combos::serve`). A
/// request that discloses only a fact never has its secret released. Under a tail shape a 408 is
/// NO_ANSWER (the prover sends the last records itself and could provoke it); under the joint
/// shape it stays UNANSWERED.
#[test]
fn the_request_policy_is_fixed_at_creation_and_checked_at_commit() {
    use pqtlsn_sol_wire::fact::{FactPolicy, AT_LEAST};
    use pqtlsn_sol_wire::statement::{SPLIT_PROVED_TAIL, SPLIT_PROVER_TAIL};
    let mut w = World::new();
    let fact = FactPolicy::new(AT_LEAST, b"1").unwrap().to_bytes();
    // Refused at creation: an unknown shape or disclosure, fact bytes on a full request, a
    // malformed fact.
    assert!(create_with_policy(&mut w, 140, 3, rq::DISCLOSE_FULL, [0; 34]).is_err(), "unknown shape");
    assert!(create_with_policy(&mut w, 141, rq::SHAPE_JOINT, 2, [0; 34]).is_err(), "unknown disclosure");
    assert!(create_with_policy(&mut w, 142, rq::SHAPE_JOINT, rq::DISCLOSE_FULL, fact).is_err(), "fact bytes on a full request");
    assert!(create_with_policy(&mut w, 143, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, [9; 34]).is_err(), "a malformed fact");
    // Review 7.3: a fact is about the credential that fetched it, the requester's own, so a pool
    // request never discloses one.
    let (q, tpl) = (price_query().encode(), template_bytes());
    let pool_fact = pqtlsn_sol_wire::ix::CreateRequest {
        disclosure: rq::DISCLOSE_FACT,
        fact_policy: fact,
        ..w.pool_terms(144, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)
    };
    let e = w.create(&pool_fact).unwrap_err();
    assert!(e.contains("Custom(24)"), "a pool fact: {e}");

    let resp_408 = b"HTTP/1.1 408 Request Timeout\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Length: 0\r\n\r\n".to_vec();
    let run = |w: &mut World, nonce: u64, shape: u8, split: u8, resp: &[u8]| -> Result<Address, String> {
        let req = create_with_policy(w, nonce, shape, rq::DISCLOSE_FULL, [0; 34])?;
        let sats = [nonce as u8; 32];
        let mut s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(resp), &sats));
        s.statement.split = split;
        w.commit(req, &s)?;
        w.release(req, &s, 400 + nonce as u32).unwrap();
        w.open(req).unwrap();
        Ok(req)
    };
    // A prover-held tail, authenticated engine: the statement must say so.
    assert!(run(&mut w, 150, rq::SHAPE_PROVER_TAIL, 0, &resp_408).is_err(), "a joint statement for a tail request");
    let req = run(&mut w, 151, rq::SHAPE_PROVER_TAIL, SPLIT_PROVER_TAIL, &resp_408).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::NO_ANSWER, "a 408 under a tail");
    assert_eq!(u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap()), 0x300 | 408);
    let req = run(&mut w, 152, rq::SHAPE_JOINT, 0, &resp_408).unwrap();
    assert_eq!(w.state(&req), rq::UNANSWERED, "a 408 to a joint request is the server's answer");
    assert!(run(&mut w, 153, rq::SHAPE_JOINT, SPLIT_PROVER_TAIL, &http("{}")).is_err(), "a tail statement for a joint request");
    // A proved tail runs under the asymmetric engine only.
    assert!(run(&mut w, 154, rq::SHAPE_PROVED_TAIL, SPLIT_PROVED_TAIL, &http("{}")).is_err(), "a proved tail under the authenticated engine");
    // The policy reads back with the answer.
    let req = run(&mut w, 155, rq::SHAPE_PROVER_TAIL, SPLIT_PROVER_TAIL, &http("{\"data\":{\"price\":5}}")).unwrap();
    let d = w.data(&req);
    let a = pqtlsn_sol_wire::account::answer(&d).unwrap();
    assert_eq!((a.shape, a.disclosure, a.fact_policy), (rq::SHAPE_PROVER_TAIL, rq::DISCLOSE_FULL, [0; 34]));
    assert_eq!(a.mode, rq::MODE_SELF, "a tail is mode A's");

    // A fact: asymmetric, one seat. A statement naming three seats does not commit; one seat
    // does, and its secret is never taken.
    let req = create_with_policy(&mut w, 160, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, fact).unwrap();
    assert_eq!(w.data(&req)[rq::FACT_POLICY..rq::FACT_POLICY + 34], fact);
    let sats = [0x60; 32];
    let mut s = canned::session(&w.context(req), sats, [0x60; 32], canned::records(&canned::Spec::new(&http("{}")), &sats));
    s.statement.engine = ENGINE_ASYMMETRIC_SHARED;
    (s.statement.seats, s.statement.threshold) = (3, 2);
    assert!(w.commit(req, &s).is_err(), "a fact on three seats");
    let req = create_with_policy(&mut w, 161, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, fact).unwrap();
    let mut s = canned::session(&w.context(req), sats, [0x61; 32], canned::records(&canned::Spec::new(&http("{}")), &sats));
    s.statement.engine = ENGINE_ASYMMETRIC_SHARED;
    // Under a fact no pad is posted (it would give the seat the secret): the seal refuses one.
    let e = w.commit(req, &s).unwrap_err();
    assert!(e.contains("Custom(21)"), "a pad posted for a fact: {e}");
    assert_eq!(w.state(&req), rq::CLAIMED, "not sealed");
    (s.pad, s.salt) = ([0; 32], [0; 32]);
    let p = w.prover.insecure_clone();
    w.seal(req, &s, &p).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED, "sealed without a pad");
    let req = create_with_policy(&mut w, 162, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, fact).unwrap();
    let s = canned::session(&w.context(req), sats, [0x62; 32], canned::records(&canned::Spec::new(&http("{}")), &sats));
    let s = canned::Session { pad: [0; 32], salt: [0; 32], statement: Statement { engine: ENGINE_ASYMMETRIC_SHARED, ..s.statement }, ..s };
    w.commit(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    let err = w.release(req, &s, 470).unwrap_err();
    assert!(err.contains("Custom(26)"), "a secret released for a fact request: {err}");
    assert_eq!(w.state(&req), rq::COMMITTED);
    // The submitter never posted its fact: at the window's end the request expires with every
    // amount back to its requester (the self-proving prover), and the seat, which had nothing to
    // sign, is not recorded silent.
    let bp = w.balance(&w.prover_token);
    w.svm.warp_to_slot(w.release_end(&req) + 1);
    let prover_token = w.prover_token;
    w.settle_with(req, prover_token).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::EXPIRED);
    assert_eq!(d[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_FACT_UNPOSTED.to_le_bytes(), "not the seat's silence");
    assert_eq!(w.balance(&w.prover_token) - bp, SEAT_FEE + BUILDER_ON_SEAT);
}

/// A FACT request concludes only on the value its submitter posted (selective-disclosure study
/// §B.2): the seat's fact release before the post is refused (so the seat cannot conclude alone); only
/// the submitter posts, once; a release signed for another output, another response commitment,
/// another statement or another request is refused; the release over the posted fact concludes the
/// request with the fact as its answer, and the secret release stays shut.
#[test]
fn a_fact_concludes_only_on_the_value_the_submitter_posted() {
    use pqtlsn_sol_wire::fact::{FactBody, FactPolicy, FactRelease, AT_LEAST, KIND_FACT};
    let mut w = World::new();
    let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap();
    const DATE: u64 = 1_765_188_000;
    let body = |output: u8| FactBody::new(policy, output, None, DATE).unwrap();
    let post = |output: u8| {
        let (b, n) = body(output).post_bytes();
        b[..n].to_vec()
    };
    let req = create_with_policy(&mut w, 170, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, policy.to_bytes()).unwrap();
    let sats = [0x70; 32];
    let s = canned::session(&w.context(req), sats, [0x70; 32], canned::records(&canned::Spec::new(&http("{\"balance\":1500}")), &sats));
    let s = canned::Session { pad: [0; 32], salt: [0; 32], statement: Statement { engine: ENGINE_ASYMMETRIC_SHARED, ..s.statement }, ..s };
    w.commit(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    let d = w.data(&req);
    let program = w.program.to_bytes();
    let rel = |output: u8| FactRelease {
        program_id: program,
        request: req.to_bytes(),
        statement_digest: d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32].try_into().unwrap(),
        resp_commit: d[rq::RESP_COMMIT..rq::RESP_COMMIT + 32].try_into().unwrap(),
        n_records: u32::from_le_bytes(d[rq::N_RECORDS..rq::N_RECORDS + 4].try_into().unwrap()),
        fact: body(output).digest(&Keccak256),
    };
    let sign = |r: &FactRelease, leaf: u32| seat_key().sign(leaf, &r.digest(&Keccak256), &[3; 20]).unwrap();
    let release = |w: &mut World, r: &FactRelease, leaf: u32| {
        let ix = w.ix.fact_release(w.payer.pubkey(), req, w.seat, &sign(r, leaf));
        w.send("fact_release", &[ix], &[])
    };
    // Seat signatures alone, before the submitter posted anything: refused.
    assert!(release(&mut w, &rel(1), 500).is_err(), "a fact release before the post");
    // Only the submitter posts.
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let ix = w.ix.post_fact(stranger.pubkey(), req, &post(1));
    assert!(w.send("post_fact", &[ix], &[&stranger]).is_err(), "a post by another key");
    let prover = w.prover.insecure_clone();
    let mut not_a_bit = post(1);
    not_a_bit[0] = 2;
    let ix = w.ix.post_fact(prover.pubkey(), req, &not_a_bit);
    assert!(w.send("post_fact", &[ix], &[&prover]).is_err(), "an output that is not a bit");
    let subject = FactBody { subject: pqtlsn_sol_wire::fact::FactSubject::new(1, b"alice").unwrap(), ..body(1) }.post_bytes();
    let ix = w.ix.post_fact(prover.pubkey(), req, &subject.0[..subject.1]);
    assert!(w.send("post_fact", &[ix], &[&prover]).is_err(), "a subject the policy did not ask for");
    let ix = w.ix.post_fact(prover.pubkey(), req, &post(1));
    w.send("post_fact", &[ix], &[&prover]).unwrap();
    let ix = w.ix.post_fact(prover.pubkey(), req, &post(0));
    assert!(w.send("post_fact", &[ix], &[&prover]).is_err(), "a second post");
    assert_eq!(w.state(&req), rq::COMMITTED);
    // Releases for anything but the posted fact under the stored commitment: refused.
    let good = rel(1);
    let r2 = pqtlsn_sol_wire::records::buffer_commitment(
        &Keccak256,
        &canned::records(&canned::Spec::new(&http("{\"balance\":10}")), &sats).iter().map(Vec::as_slice).collect::<Vec<_>>(),
    );
    for (what, r) in [
        ("the other output", rel(0)),
        ("another response commitment", FactRelease { resp_commit: r2, ..good }),
        ("another statement", FactRelease { statement_digest: [1; 32], ..good }),
        ("another request", FactRelease { request: [1; 32], ..good }),
        ("another record count", FactRelease { n_records: good.n_records + 1, ..good }),
    ] {
        assert!(release(&mut w, &r, 510).is_err(), "{what}");
    }
    assert_eq!(w.state(&req), rq::COMMITTED);
    let cu = release(&mut w, &good, 520).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::FULFILLED);
    assert_eq!((d[rq::RESULT_KIND], d[rq::RESULT_LEN], d[rq::RESULT_VALUE]), (KIND_FACT, 1, 1));
    let a = pqtlsn_sol_wire::account::answer(&d).unwrap();
    assert_eq!((a.disclosure, a.fact_policy, a.date_unix), (rq::DISCLOSE_FACT, policy.to_bytes(), DATE));
    assert!(release(&mut w, &good, 521).is_err(), "a second release by the seat");
    assert!(w.release(req, &s, 530).is_err(), "the secret release stays shut");
    println!("fact release: {cu} CU");
    // A fact is an outcome like any: the seat and the builders' share of its fee (a self-proving
    // request has no prover fee), nothing back to the requester.
    let (bp, bs, bb) = (w.balance(&w.prover_token), w.earned(), w.built());
    let prover_token = w.prover_token;
    w.settle_with(req, prover_token).unwrap();
    let paid = (w.balance(&w.prover_token) - bp, w.earned() - bs, w.built() - bb);
    assert_eq!(paid, (0, SEAT_FEE, BUILDER_ON_SEAT));
}

/// Kimi money F4: `CreateRequest` refuses a fact whose queries the fact protocol could never
/// serve (the seat refuses it only after the session, and the escrow waited for the deadline): a
/// decimal predicate over a string or a byte range, a digest over a number, a subject that is not
/// a member of the value's object. The servable shapes are created.
#[test]
fn a_fact_the_protocol_cannot_serve_is_not_created() {
    use pqtlsn_sol_extract::{TYPE_BOOL, TYPE_STRING};
    use pqtlsn_sol_wire::fact::{FactPolicy, AT_LEAST, KECCAK256};
    let mut w = World::new();
    w.v1 = true;
    let json = |path: &[&[u8]], ty| {
        let segs: Vec<Seg> = path.iter().map(|k| Seg::Key(k)).collect();
        Query::json(b"application/json", &segs, ty, 1 << 20, true).unwrap()
    };
    let at_least = FactPolicy::new(AT_LEAST, b"1000").unwrap();
    let digest = FactPolicy::new(KECCAK256, &[7; 32]).unwrap();
    let number = json(&[b"data", b"balance"], TYPE_NUMBER);
    let string = json(&[b"data", b"memo"], TYPE_STRING);
    let range = Query::byte_range(b"application/json", 0, 4, 1 << 20, true).unwrap();
    let owner = json(&[b"data", b"owner"], TYPE_STRING);
    let cases: [(&str, FactPolicy, Vec<u8>, bool); 9] = [
        ("decimal over a number", at_least, number.encode().to_vec(), true),
        ("decimal over a string", at_least, string.encode().to_vec(), false),
        ("decimal over a byte range", at_least, range.encode().to_vec(), false),
        ("decimal over a boolean", at_least, json(&[b"data", b"ok"], TYPE_BOOL).encode().to_vec(), false),
        ("digest over a string", digest, string.encode().to_vec(), true),
        ("digest over a number", digest, number.encode().to_vec(), false),
        ("subject in the value's object", at_least.with_subject(), [number.encode(), owner.encode()].concat(), true),
        ("subject in another object", at_least.with_subject(), [number.encode(), json(&[b"other", b"owner"], TYPE_STRING).encode()].concat(), false),
        ("subject the value itself", at_least.with_subject(), [number.encode(), number.encode()].concat(), false),
    ];
    for (i, (what, policy, q, servable)) in cases.into_iter().enumerate() {
        let r = create_with_queries(&mut w, 190 + i as u64, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, policy.to_bytes(), &q);
        match (servable, r) {
            (true, r) => assert!(r.is_ok(), "{what}: {r:?}"),
            (false, r) => assert!(r.as_ref().is_err_and(|e| e.contains("Custom(26)")), "{what}: {r:?}"),
        }
    }
}

/// A fact bound to its subject (docs/DESIGN.md §6): a policy with the subject flag needs exactly
/// two queries at creation (the value, then a member of the same object naming the account); the
/// post must carry a subject; a release over a fact with another subject or date is refused; the
/// release over the posted fact concludes with the subject as result row 1 and the response's
/// `Date` as `RESULT_DATE`.
#[test]
fn a_fact_with_a_subject_concludes_with_the_subject_as_row_1_and_the_date() {
    use pqtlsn_sol_extract::TYPE_STRING;
    use pqtlsn_sol_wire::fact::{FactBody, FactPolicy, FactRelease, FactSubject, AT_LEAST};
    let mut w = World::new();
    // Two queries and the template make `CreateRequest` 1,259 B: past a legacy transaction, so a
    // request with a subject is created (and the rest sent) in v1 transactions.
    w.v1 = true;
    let policy = FactPolicy::new(AT_LEAST, b"1000").unwrap().with_subject();
    let balance = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"balance")], TYPE_NUMBER, 1 << 20, true).unwrap();
    let owner = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"owner")], TYPE_STRING, 1 << 20, true).unwrap();
    let both = [balance.encode(), owner.encode()].concat();
    assert!(
        create_with_queries(&mut w, 180, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, policy.to_bytes(), &balance.encode()).is_err(),
        "the flag with one query"
    );
    let plain = FactPolicy { subject: false, ..policy };
    assert!(create_with_queries(&mut w, 181, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, plain.to_bytes(), &both).is_err(), "two queries without the flag");
    let req = create_with_queries(&mut w, 182, rq::SHAPE_JOINT, rq::DISCLOSE_FACT, policy.to_bytes(), &both).unwrap();
    let sats = [0x72; 32];
    let s = canned::session(
        &w.context(req),
        sats,
        [0x72; 32],
        canned::records(&canned::Spec::new(&http("{\"data\":{\"balance\":1500,\"owner\":\"alice\"}}")), &sats),
    );
    let s = canned::Session { pad: [0; 32], salt: [0; 32], statement: Statement { engine: ENGINE_ASYMMETRIC_SHARED, ..s.statement }, ..s };
    w.commit(req, &s).unwrap();
    const DATE: u64 = 1_765_188_000;
    let alice = FactSubject::new(TYPE_STRING, b"alice").unwrap();
    let fact = FactBody::new(policy, 1, Some(alice), DATE).unwrap();
    let (d, program) = (w.data(&req), w.program.to_bytes());
    let rel = |f: &FactBody| FactRelease {
        program_id: program,
        request: req.to_bytes(),
        statement_digest: d[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32].try_into().unwrap(),
        resp_commit: d[rq::RESP_COMMIT..rq::RESP_COMMIT + 32].try_into().unwrap(),
        n_records: u32::from_le_bytes(d[rq::N_RECORDS..rq::N_RECORDS + 4].try_into().unwrap()),
        fact: f.digest(&Keccak256),
    };
    let release = |w: &mut World, r: &FactRelease, leaf: u32| {
        let sig = seat_key().sign(leaf, &r.digest(&Keccak256), &[3; 20]).unwrap();
        let ix = w.ix.fact_release(w.payer.pubkey(), req, w.seat, &sig);
        w.send("fact_release", &[ix], &[])
    };
    let prover = w.prover.insecure_clone();
    let no_subject = FactBody { subject: FactSubject::NONE, policy: plain, ..fact }.post_bytes();
    let ix = w.ix.post_fact(prover.pubkey(), req, &no_subject.0[..no_subject.1]);
    assert!(w.send("post_fact", &[ix], &[&prover]).is_err(), "a post without the subject");
    let (b, n) = fact.post_bytes();
    let ix = w.ix.post_fact(prover.pubkey(), req, &b[..n]);
    w.send("post_fact", &[ix], &[&prover]).unwrap();
    let mallory = FactBody { subject: FactSubject::new(TYPE_STRING, b"mallory").unwrap(), ..fact };
    assert!(release(&mut w, &rel(&mallory), 600).is_err(), "a release over another subject");
    assert!(release(&mut w, &rel(&FactBody { date_unix: DATE + 1, ..fact }), 601).is_err(), "a release over another date");
    release(&mut w, &rel(&fact), 602).unwrap();
    let d = w.data(&req);
    let a = pqtlsn_sol_wire::account::answer(&d).unwrap();
    assert_eq!((d[rq::STATE], a.value, a.date_unix, a.n_queries), (rq::FULFILLED, &[1u8][..], DATE, 2));
    let row = pqtlsn_sol_wire::account::result(&d, 1).unwrap();
    assert_eq!((row.code, row.kind, row.value), (0, TYPE_STRING, &b"alice"[..]));
}

/// A proved tail through the program (`pqtlsn_mpc::tailproof`): a request created with the
/// proved-tail shape, the asymmetric engine, the statement's split byte 4 (the
/// notary sealed the request after a client `KeyUpdate` and proved it to the prover). It commits,
/// the seat's release opens it, and the answer carries the shape. The same request refuses a
/// statement that says the request was joint, and a proved-tail request on the authenticated
/// engine does not commit.
#[test]
fn a_proved_tail_request_commits_and_fulfils_on_one_asymmetric_seat() {
    use pqtlsn_sol_wire::statement::{ENGINE_AUTHENTICATED_SHARED, SPLIT_PROVED_TAIL_ASK};
    let mut w = World::new();
    let sats = [0x70; 32];
    let session = |w: &World, req: Address, engine: u8, split: u8, salt: u8| {
        let s = canned::session(&w.context(req), sats, [salt; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats));
        canned::Session { statement: Statement { engine, split, ..s.statement }, ..s }
    };
    let req = create_with_policy(&mut w, 170, rq::SHAPE_PROVED_TAIL, rq::DISCLOSE_FULL, [0; 34]).unwrap();
    assert!(w.commit(req, &session(&w, req, ENGINE_ASYMMETRIC_SHARED, 0, 0x71)).is_err(), "a joint statement for a proved-tail request");
    assert!(
        w.commit(req, &session(&w, req, ENGINE_AUTHENTICATED_SHARED, SPLIT_PROVED_TAIL_ASK, 0x72)).is_err(),
        "a proved tail on the authenticated engine"
    );
    let s = session(&w, req, ENGINE_ASYMMETRIC_SHARED, SPLIT_PROVED_TAIL_ASK, 0x73);
    w.commit(req, &s).unwrap();
    w.release(req, &s, 480).unwrap();
    w.open(req).unwrap();
    let d = w.data(&req);
    assert_eq!(d[rq::STATE], rq::FULFILLED);
    assert_eq!(pqtlsn_sol_wire::account::answer(&d).unwrap().shape, rq::SHAPE_PROVED_TAIL, "the answer names the policy");
}

/// docs/DESIGN.md §2, "The deadline": `Seal` lands strictly before the deadline slot, since a seat refuses a
/// commitment at the deadline (`chain.rs` `wait_committed`): a seal on the deadline slot would
/// otherwise be a commitment no seat releases. The control seals one slot earlier.
#[test]
fn a_seal_on_the_deadline_slot_is_refused() {
    let mut w = World::new();
    let p = w.prover.insecure_clone();
    for (nonce, at_deadline) in [(34u64, true), (35, false)] {
        let req = w.create_request_with(nonce, &price_query(), 400, 400);
        let sats = [nonce as u8; 32];
        let s =
            canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
        let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
        w.svm.warp_to_slot(deadline - 2);
        let buf = s.buffer();
        let ix = w.ix.commit(p.pubkey(), req, w.seat, &s.statement.to_bytes(), buf.len() as u32);
        w.send("commit", &w.with_buffer(req, buf.len(), &p, ix), &[&p]).unwrap();
        w.upload(req, &buf, &p).unwrap();
        w.svm.warp_to_slot(if at_deadline { deadline } else { deadline - 1 });
        let r = w.seal(req, &s, &p);
        if at_deadline {
            let e = r.unwrap_err();
            assert!(e.contains("Custom(2)"), "a seal on the deadline slot: {e}");
            assert_eq!(w.state(&req), rq::CLAIMED);
        } else {
            r.unwrap();
            assert_eq!(w.state(&req), rq::COMMITTED, "the slot before the deadline");
        }
    }
}

/// C8 and the named prover: a pool request is joint (a tail lets its prover, a stranger, choose
/// the question's body), and a pool request that names a prover is claimed by that key alone; a
/// self-proving request names none.
#[test]
fn a_pool_request_is_joint_and_only_its_named_prover_claims_it() {
    let mut w = World::new();
    let (q, tpl) = (price_query().encode(), template_bytes());
    for shape in [rq::SHAPE_PROVED_TAIL, rq::SHAPE_PROVER_TAIL] {
        let terms = pqtlsn_sol_wire::ix::CreateRequest { shape, ..w.pool_terms(200 + u64::from(shape), &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) };
        let e = w.create(&terms).unwrap_err();
        assert!(e.contains("Custom(24)"), "a pool request with tail shape {shape}: {e}");
    }
    let named = Keypair::new();
    w.svm.airdrop(&named.pubkey(), 1_000_000_000).unwrap();
    let terms = pqtlsn_sol_wire::ix::CreateRequest { prover: named.pubkey().to_bytes(), ..w.pool_terms(210, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) };
    let req = w.create(&terms).unwrap();
    assert_eq!(w.data(&req)[rq::PROVER..rq::PROVER + 32], named.pubkey().to_bytes());
    let p = w.prover.insecure_clone();
    let e = w.send("claim", &[w.ix.claim(p.pubkey(), req)], &[&p]).unwrap_err();
    assert!(e.contains("Custom(27)"), "a key the request does not name: {e}");
    assert_eq!(w.state(&req), rq::OPEN);
    w.send("claim", &[w.ix.claim(named.pubkey(), req)], &[&named]).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], &d[rq::SUBMITTER..rq::SUBMITTER + 32]), (rq::CLAIMED, &named.pubkey().to_bytes()[..]));
    // A claim costs nothing but its transaction: the escrow holds the fees and nothing else.
    assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), ESCROWED);
}

/// docs/DESIGN.md §2 (RELEASED): a released request that nobody opens settles after `OPEN_GRACE` past its
/// release end: the seat, whose release is on-chain, is paid; the prover fee goes back to the
/// requester (no outcome was reached, and anyone could have opened it); nothing opens it after.
/// Before then it does not settle.
#[test]
fn a_released_request_nobody_opens_settles_after_the_open_grace() {
    let mut w = World::new();
    let (req, _) = up_to_release(&mut w, 40, &canned::Spec::new(&http("{\"data\":{\"price\":2}}")));
    let end = w.release_end(&req) + rq::OPEN_GRACE;
    w.svm.warp_to_slot(end);
    let e = w.settle(req).unwrap_err();
    assert!(e.contains("Custom(13)"), "inside the open grace: {e}");
    w.svm.warp_to_slot(end + 1);
    let (bp, br, bs, bb) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.earned(), w.built());
    w.settle(req).unwrap();
    assert_eq!(w.balance(&w.prover_token), bp, "no outcome: no prover fee");
    assert_eq!(w.balance(&w.requester_token) - br, PROVER_FEE + BUILDER_ON_PROVER, "the prover fee back to the requester, and its share");
    assert_eq!(w.earned() - bs, SEAT_FEE, "the seat released: paid");
    assert_eq!(w.built() - bb, BUILDER_ON_SEAT, "the builders' share of the seat fee");
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED]), (rq::RELEASED, 1), "settled unopened");
    let e = w.send("open", &[w.ix.open(w.payer.pubkey(), req, w.buffer_of(req), OPEN_BUDGET)], &[]).unwrap_err();
    assert!(e.contains("Custom(1)"), "nothing opens a settled request: {e}");
    w.send("close_buffer", &[w.ix.close_buffer(req, w.prover.pubkey())], &[]).unwrap();
    let r = w.requester.insecure_clone();
    w.send("close", &[w.ix.close_request(r.pubkey(), req, w.requester_token, w.payer.pubkey())], &[&r]).unwrap();
}

/// docs/DESIGN.md §2 (flow step 9): after `CLOSE_GRACE` past its settlement anyone closes a request, unsigned:
/// the rent still goes to the account that paid it, and what the escrow holds to the requester's
/// token account; another token account, or another rent payer, is refused.
#[test]
fn anyone_closes_a_settled_request_after_the_close_grace() {
    let mut w = World::new();
    let req = w.create_request(91, &price_query());
    w.svm.warp_to_slot(w.now().0 + DEADLINE_IN + 1);
    w.settle(req).unwrap();
    let settled = u64::from_le_bytes(w.data(&req)[rq::SETTLE_SLOT..rq::SETTLE_SLOT + 8].try_into().unwrap());
    assert_eq!(settled, w.now().0, "the settlement's slot");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let (payer, rt) = (w.payer.pubkey(), w.requester_token);
    // Residue in the escrow (anyone may send it tokens) goes to the requester.
    let escrow = w.ix.pdas.escrow(&req);
    let mut e = w.svm.get_account(&escrow).unwrap();
    e.data[64..72].copy_from_slice(&9u64.to_le_bytes());
    w.svm.set_account(escrow, e).unwrap();
    w.svm.warp_to_slot(settled + rq::CLOSE_GRACE);
    let by = |w: &mut World, token: Address, to: Address| {
        let ix = w.ix.close_request_by(stranger.pubkey(), req, token, to);
        w.send_signed_v0("close_by_anyone", &[ix], &stranger)
    };
    let e = by(&mut w, rt, payer).unwrap_err();
    assert!(e.contains("Custom(13)"), "inside the grace: {e}");
    w.svm.warp_to_slot(settled + rq::CLOSE_GRACE + 1);
    let strangers_token = token_acct(&mut w.svm, &stranger.pubkey(), 0);
    assert!(by(&mut w, strangers_token, payer).is_err(), "the residue is the requester's");
    assert!(by(&mut w, rt, stranger.pubkey()).is_err(), "the rent is its payer's");
    let (rent, before, br) = (w.lamports(&req) + w.lamports(&escrow), w.lamports(&payer), w.balance(&rt));
    by(&mut w, rt, payer).unwrap();
    assert_eq!(w.lamports(&payer), before + rent, "the rent to its payer");
    assert_eq!(w.balance(&rt) - br, 9, "the residue to the requester");
    assert_eq!(w.lamports(&req), 0);
}

/// Review K7: a deadline more than `MAX_DEADLINE_SLOTS` ahead (`u64::MAX`, which no slot
/// passes) is refused, in either mode; a request at the longest deadline, sealed at its last
/// slot and never released, expires at its release end and closes with its buffer.
#[test]
fn a_deadline_past_the_longest_is_refused_so_every_request_settles_and_closes() {
    let mut w = World::new();
    let (q, tpl) = (price_query().encode(), template_bytes());
    let longest = w.now().0 + rq::MAX_DEADLINE_SLOTS;
    for (nonce, deadline_slot, mode) in [(220u64, u64::MAX, rq::MODE_POOL), (221, longest + 1, rq::MODE_POOL), (222, u64::MAX, rq::MODE_SELF)] {
        let pool = w.pool_terms(nonce, &q, &tpl, 1, CLAIM_WINDOW);
        let terms = if mode == rq::MODE_SELF {
            pqtlsn_sol_wire::ix::CreateRequest { deadline_slot, mode, prover_fee: 0, claim_window: 0, template_bytes: &[], ..pool }
        } else {
            pqtlsn_sol_wire::ix::CreateRequest { deadline_slot, ..pool }
        };
        let e = w.create(&terms).unwrap_err();
        assert!(e.contains("Custom(2)"), "deadline {deadline_slot} in mode {mode}: {e}");
    }
    let req = w.create_request_with(223, &price_query(), rq::MAX_DEADLINE_SLOTS, u64::MAX);
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    assert_eq!(deadline, longest);
    let sats = [0x23; 32];
    let s = canned::session(&w.context(req), sats, [0x23; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats));
    w.svm.warp_to_slot(deadline - 1);
    let p = w.prover.insecure_clone();
    w.commit(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    let end = w.release_end(&req);
    assert_eq!(end, deadline - 1 + rq::RELEASE_WINDOW_SLOTS);
    w.svm.warp_to_slot(end);
    let e = w.settle(req).unwrap_err();
    assert!(e.contains("Custom(13)"), "inside the release window: {e}");
    w.settle_late(req).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED]), (rq::EXPIRED, 1));
    w.send("close_buffer", &[w.ix.close_buffer(req, p.pubkey())], &[]).unwrap();
    let r = w.requester.insecure_clone();
    w.send("close", &[w.ix.close_request(r.pubkey(), req, w.requester_token, w.payer.pubkey())], &[&r]).unwrap();
    assert_eq!(w.lamports(&req), 0);
}

/// Review K5: a request whose buffer is still open does not close (`IN_USE`), so the client's
/// close (the CLI's `close-request`, the `demo`) closes the buffer first, in one transaction:
/// the buffer's rent to its submitter, the request's to its payer.
#[test]
fn closing_a_settled_request_closes_its_buffer_first() {
    let mut w = World::new();
    let req = happy(&mut w, 224, &canned::Spec::new(&http("{\"data\":{\"price\":6}}")));
    assert_eq!(w.state(&req), rq::FULFILLED);
    // Devin Q3: `Settle` takes no data, as no instruction takes more than it reads.
    let mut long = w.ix.settle(req, w.seat, w.prover_token, w.requester_token, w.seat_token);
    long.data.push(0);
    let e = w.send("settle", &[long], &[]).unwrap_err();
    assert!(e.contains("InvalidInstructionData"), "trailing data: {e}");
    w.settle(req).unwrap();
    let r = w.requester.insecure_clone();
    let e = w.send("close", &[w.ix.close_request(r.pubkey(), req, w.requester_token, w.payer.pubkey())], &[&r]).unwrap_err();
    assert!(e.contains("Custom(22)"), "the buffer still open: {e}");
    let (buffer, submitter) = (w.buffer_of(req), w.prover.pubkey());
    let (buffer_rent, before) = (w.lamports(&buffer), w.lamports(&submitter));
    let ixs = w.ix.close_settled(r.pubkey(), req, &w.data(&req), w.requester_token).unwrap();
    assert_eq!(ixs.len(), 2);
    w.send("close_settled", &ixs, &[&r]).unwrap();
    assert_eq!((w.lamports(&req), w.lamports(&buffer)), (0, 0));
    assert_eq!(w.lamports(&submitter), before + buffer_rent, "the buffer's rent to its submitter");
}

/// Devin F-D2: a record of the largest ciphertext a seal takes (`2^14 + 256` bytes: 16 KiB of
/// response, its content type and 239 bytes of padding) opens within the compute cap with one,
/// two and eight queries, at the client's budget and at the smallest (one 64-byte chunk a
/// transaction): `Open` checkpoints inside a record, so no record is a unit of work.
#[test]
fn a_largest_record_opens_within_the_cap_whatever_the_queries() {
    let symbol =
        Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"symbol")], pqtlsn_sol_extract::TYPE_STRING, 1 << 20, false).unwrap();
    let mut rows = Vec::new();
    for (n, budget) in [(1usize, None), (2, None), (8, None), (8, Some(64u32))] {
        let mut w = World::new();
        w.v1 = true;
        let queries: Vec<Query> = (0..n).map(|k| if k % 2 == 0 { price_query() } else { symbol }).collect();
        let req = create_multi(&mut w, 140 + n as u64, &queries).unwrap();
        let sats = [0x14; 32];
        let mut spec = canned::Spec::new(&http(&body_of(16_500)));
        spec.padding = (1 << 14) + 256 - (1 << 14) - 1 - 16;
        let s = canned::session(&w.context(req), sats, [0x14; 32], canned::records(&spec, &sats));
        let largest = s.records.iter().map(|r| r.len() - 5).max().unwrap();
        assert_eq!(largest, pqtlsn_sol_wire::records::MAX_PAYLOAD, "the largest record a seal takes");
        w.commit(req, &s).unwrap();
        w.release(req, &s, 400 + n as u32).unwrap();
        let budget = budget.unwrap_or_else(|| pqtlsn_sol_client::open_budget(n));
        let (mut txs, mut most) = (0, 0u64);
        while w.state(&req) == rq::RELEASED {
            let ix = w.ix.open(w.payer.pubkey(), req, w.buffer_of(req), budget);
            let cu = w.send("open", &[ix], &[]).unwrap();
            (txs, most) = (txs + 1, most.max(cu));
            assert!(txs < 2_000);
        }
        assert_eq!(w.state(&req), rq::FULFILLED);
        rows.push(format!("{n} queries, budget {budget}: {txs} open tx, max {most} CU/tx"));
        assert!(most <= 1_400_000);
    }
    eprintln!("{}", rows.join("\n"));
}

/// Review K8: the client prints a request (`pqtlsn-sol show`, `fact`) only once it is the
/// program's: owned by it, a request's head, at the request address of the requester and nonce it
/// records. The same bytes owned by another program, or by the program at another address, or cut
/// short, are not.
#[test]
fn the_client_shows_only_a_request_the_program_made() {
    let mut w = World::new();
    let req = happy(&mut w, 225, &canned::Spec::new(&http("{\"data\":{\"price\":7}}")));
    let pdas = w.ix.pdas;
    let a = w.svm.get_account(&req).unwrap();
    assert_eq!(pdas.check_request(&req, &a.owner, &a.data), Ok(()));
    assert!(pqtlsn_sol_wire::account::answer(&a.data).is_some());
    let system = pqtlsn_sol_client::SYSTEM;
    assert_eq!(pdas.check_request(&req, &system, &a.data), Err("not owned by the program"));
    let elsewhere = Address::new_from_array([0x42; 32]);
    assert_eq!(pdas.check_request(&elsewhere, &a.owner, &a.data), Err("not at the address of the requester and nonce it records"));
    assert_eq!(pdas.check_request(&req, &a.owner, &a.data[..rq::HEAD_LEN - 1]), Err("not a request"));
    let mut other = a.data.clone();
    other[rq::NONCE] ^= 1;
    assert_eq!(pdas.check_request(&req, &a.owner, &other), Err("not at the address of the requester and nonce it records"));
}

/// Review K9: after a lapsed claim reopened the request (it records no submitter or buffer), the
/// client's close (`pqtlsn-sol close-buffer`, `Ix::close_buffer_for`) still names the orphan: the
/// keypair's own upload by default, or `--submitter`'s; with a submitter recorded, that one's.
#[test]
fn the_client_closes_the_orphan_of_a_reopened_request() {
    let mut w = World::new();
    let req = w.create_request(226, &price_query());
    let sats = [0x26; 32];
    let s = canned::session(&w.context(req), sats, [0x26; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":8}}")), &sats));
    let p = w.prover.insecure_clone();
    let buf = s.buffer();
    let ix = w.ix.commit(p.pubkey(), req, w.seat, &s.statement.to_bytes(), buf.len() as u32);
    w.send("commit", &w.with_buffer(req, buf.len(), &p, ix), &[&p]).unwrap();
    let orphan = w.buffer_of(req);
    let recorded = w.ix.close_buffer_for(req, &w.data(&req), None, w.payer.pubkey()).unwrap();
    assert_eq!(recorded.accounts[1].pubkey, orphan, "the recorded submitter's buffer");
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    w.settle(req).unwrap();
    assert_eq!(w.state(&req), rq::OPEN);
    let d = w.data(&req);
    let by_flag = w.ix.close_buffer_for(req, &d, Some(p.pubkey()), w.payer.pubkey()).unwrap();
    let by_default = w.ix.close_buffer_for(req, &d, None, p.pubkey()).unwrap();
    assert_eq!(by_flag, by_default);
    assert_eq!(by_default.accounts[1].pubkey, orphan);
    let (rent, before) = (w.lamports(&orphan), w.lamports(&p.pubkey()));
    w.send("close_orphan", &[by_default], &[]).unwrap();
    assert_eq!((w.lamports(&orphan), w.lamports(&p.pubkey())), (0, before + rent));
}

/// Review K3's corner: at slot 0 there is no earlier slot to make the key's last, so `ExpireSeat`
/// is refused there rather than leaving the key live in the slot it was expired; from slot 1 it
/// ends the key in its own slot.
#[test]
fn a_key_is_not_expired_at_slot_zero_where_it_would_stay_live() {
    use pqtlsn_sol_wire::account::seat as st;
    let mut w = World::new();
    let owner = w.seat_owner.insecure_clone();
    let at = |w: &mut World, slot: u64| {
        let mut clock: solana_clock::Clock = w.svm.get_sysvar();
        clock.slot = slot;
        w.svm.set_sysvar(&clock);
    };
    let expiry = |w: &World| u64::from_le_bytes(w.data(&w.seat)[st::EXPIRY..st::EXPIRY + 8].try_into().unwrap());
    let before = expiry(&w);
    at(&mut w, 0);
    let e = w.send("expire_seat", &[w.ix.expire_seat(owner.pubkey(), w.seat)], &[&owner]).unwrap_err();
    assert!(e.contains("Custom(13)"), "at slot 0: {e}");
    assert_eq!(expiry(&w), before);
    at(&mut w, 1);
    w.send("expire_seat", &[w.ix.expire_seat(owner.pubkey(), w.seat)], &[&owner]).unwrap();
    assert_eq!(expiry(&w), 0, "dead from slot 1, the slot it was expired");
}

// ---------------------------------------------------------------------------------------------
// The builders' fee: 5% of each fee actually paid, escrowed at creation, stored in the request.

/// A pool request with these fees, claimed by the world's prover.
fn create_with_fees(w: &mut World, nonce: u64, prover_fee: u64, seat_fee: u64) -> Result<Address, String> {
    let (q, tpl) = (price_query().encode(), template_bytes());
    let terms = pqtlsn_sol_wire::ix::CreateRequest { prover_fee, seat_fee, ..w.pool_terms(nonce, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) };
    let req = w.create(&terms)?;
    let p = w.prover.insecure_clone();
    w.send("claim", &[w.ix.claim(p.pubkey(), req)], &[&p])?;
    Ok(req)
}

/// A self request (the requester proves it) with this seat fee.
fn create_self_with_fee(w: &mut World, nonce: u64, seat_fee: u64) -> Result<Address, String> {
    let q = price_query().encode();
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        prover_fee: 0,
        seat_fee,
        claim_window: 0,
        mode: rq::MODE_SELF,
        template_bytes: &[],
        ..w.pool_terms(nonce, &q, &[], DEADLINE_IN, 0)
    };
    w.create(&terms)
}

/// How a request ends in [`conclude`].
#[derive(Clone, Copy, Debug)]
enum End {
    /// The seat releases and the response answers the query: FULFILLED.
    Fulfilled,
    /// The response does not answer it (no such member): UNANSWERED.
    Unanswered,
    /// A fatal alert, no HTTP response: NO_ANSWER.
    NoAnswer,
    /// Nothing sealed by the deadline: EXPIRED_UNCOMMITTED.
    Uncommitted,
    /// Sealed, never released: EXPIRED_SEAT_SILENT.
    SeatSilent,
}

/// Run `req` (submitted by `submitter`) to `end`, the seat signing with `leaf`, and settle it.
fn conclude(w: &mut World, req: Address, submitter: &Keypair, end: End, leaf: u32) {
    if let End::Uncommitted = end {
        w.svm.warp_to_slot(w.now().0 + DEADLINE_IN + 1);
        w.settle(req).unwrap();
        return;
    }
    let sats = [leaf as u8 ^ 0x2b; 32];
    let records = match end {
        End::NoAnswer => vec![canned::seal(&sats, 0, &[2, 40], 21, 0)],
        End::Unanswered => canned::records(&canned::Spec::new(&http("{\"data\":{\"cost\":1}}")), &sats),
        _ => canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats),
    };
    let mut ctx = w.context(req);
    ctx.submitter = submitter.pubkey().to_bytes();
    let s = canned::session(&ctx, sats, [leaf as u8; 32], records);
    w.commit_by(req, &s, submitter).unwrap();
    if !matches!(end, End::SeatSilent) {
        w.release(req, &s, leaf).unwrap();
        w.open(req).unwrap();
    }
    w.settle_late(req).unwrap();
}

/// Every party's DREGG: prover, seat owner, builders, requester.
fn purses(w: &World) -> [u64; 4] {
    [w.balance(&w.prover_token), w.earned(), w.built(), w.balance(&w.requester_token)]
}

fn gained(before: [u64; 4], after: [u64; 4]) -> [u64; 4] {
    core::array::from_fn(|i| after[i] - before[i])
}

/// The table: each outcome pays the prover, the seat's owner, the builders and the requester
/// exactly, the builders only their share of each fee that is paid to its worker; the escrow ends
/// empty.
#[test]
fn each_outcome_pays_the_builders_their_share_of_the_fees_paid_and_nothing_else() {
    let mut w = World::new();
    let (pf, sf, bp, bs) = (PROVER_FEE, SEAT_FEE, BUILDER_ON_PROVER, BUILDER_ON_SEAT);
    let prover = w.prover.insecure_clone();
    let requester = w.requester.insecure_clone();
    let pool: [(End, [u64; 4]); 5] = [
        (End::Fulfilled, [pf, sf, bp + bs, 0]),
        (End::Unanswered, [pf, sf, bp + bs, 0]),
        (End::NoAnswer, [0, 0, 0, ESCROWED]),
        (End::Uncommitted, [0, 0, 0, ESCROWED]),
        (End::SeatSilent, [0, 0, 0, ESCROWED]),
    ];
    for (i, (end, want)) in pool.into_iter().enumerate() {
        let req = create_with_fees(&mut w, 900 + i as u64, PROVER_FEE, SEAT_FEE).unwrap();
        let before = purses(&w);
        conclude(&mut w, req, &prover, end, 900 + i as u32);
        assert_eq!(gained(before, purses(&w)), want, "pool, {end:?}");
        assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), 0, "pool, {end:?}: nothing left in escrow");
    }
    // A self request: no prover fee, a seat fee and its share; and with a zero seat fee nothing at
    // all is escrowed or paid.
    for (nonce, seat_fee, end, want) in [
        (910u64, SEAT_FEE, End::Fulfilled, [0, sf, bs, 0]),
        (911, SEAT_FEE, End::NoAnswer, [0, 0, 0, sf + bs]),
        (912, SEAT_FEE, End::Uncommitted, [0, 0, 0, sf + bs]),
        (913, 0, End::Fulfilled, [0, 0, 0, 0]),
        (914, 19, End::Fulfilled, [0, 19, 0, 0]),
    ] {
        let br = w.balance(&w.requester_token);
        let req = create_self_with_fee(&mut w, nonce, seat_fee).unwrap();
        assert_eq!(br - w.balance(&w.requester_token), seat_fee + rq::builder_share(seat_fee), "self {nonce}: escrowed");
        let before = purses(&w);
        conclude(&mut w, req, &requester, end, nonce as u32);
        assert_eq!(gained(before, purses(&w)), want, "self {nonce}, {end:?}");
        assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), 0);
    }
}

/// The builders' account is the derived associated token account and nothing else: `CreateRequest`
/// and `Settle` refuse another (even one of the builders' wallet), and `CreateRequest` refuses to
/// fund a request against one that does not exist or would refuse a plain transfer.
#[test]
fn only_the_builders_associated_account_is_taken_and_a_request_is_never_funded_against_a_missing_one() {
    let mut w = World::new();
    let (q, tpl) = (price_query().encode(), template_bytes());
    let terms = w.pool_terms(920, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW);
    let r = w.requester.insecure_clone();
    let br = w.balance(&w.requester_token);
    // Another token account of the builders' wallet, at another address.
    let decoy = Address::new_unique();
    let image = token::associated_account(&dregg_mint(), &pqtlsn_sol_client::builder_owner(), 0);
    w.svm.set_account(decoy, Account { lamports: 10_000_000, data: image.clone(), owner: token_2022(), executable: false, rent_epoch: 0 }).unwrap();
    let mut ix = w.ix.create_request(w.payer.pubkey(), r.pubkey(), w.requester_token, w.seat, &terms);
    ix.accounts.last_mut().unwrap().pubkey = decoy;
    let e = w.send("create_request", &[ix], &[&r]).unwrap_err();
    assert!(e.contains("Custom(29)"), "another account than the derived one: {e}");
    let builders = w.builder_token;
    let saved = w.svm.get_account(&builders).unwrap();
    // A builders' account that requires a memo on incoming transfers (MemoTransfer, 8), or does not
    // exist: nothing is funded.
    let mut memo = image.clone();
    memo.extend([8, 0, 1, 0, 1]);
    for (what, acct) in [
        ("a memo required", Account { data: memo, ..saved.clone() }),
        (
            "frozen",
            Account {
                data: {
                    let mut d = image.clone();
                    d[108] = 2;
                    d
                },
                ..saved.clone()
            },
        ),
        ("missing", Account::default()),
    ] {
        w.svm.set_account(builders, acct).unwrap();
        let e = w.create(&terms).unwrap_err();
        assert!(e.contains("Custom(29)"), "{what}: {e}");
    }
    assert_eq!(w.balance(&w.requester_token), br, "nothing moved");
    w.svm.set_account(builders, saved).unwrap();
    let req = w.create(&terms).unwrap();
    // `Settle` names the derived account too.
    let mut ix = w.ix.settle(req, w.seat, w.prover_token, w.requester_token, w.seat_token);
    w.svm.warp_to_slot(w.now().0 + DEADLINE_IN + 1);
    ix.accounts.last_mut().unwrap().pubkey = decoy;
    let e = w.send("settle", &[ix], &[]).unwrap_err();
    assert!(e.contains("Custom(29)"), "settle with another account: {e}");
    w.settle(req).unwrap();
}

/// A builders' account closed or changed by its owner after a request was funded does not strand
/// the request: `Settle` pays every worker and returns the builders' share to the requester.
#[test]
fn a_builders_account_gone_after_funding_never_strands_a_settlement() {
    let mut w = World::new();
    let prover = w.prover.insecure_clone();
    let builders = w.builder_token;
    let saved = w.svm.get_account(&builders).unwrap();
    let mut memo = saved.data.clone();
    memo.extend([8, 0, 1, 0, 1]);
    for (i, gone) in [Account::default(), Account { data: memo, ..saved.clone() }].into_iter().enumerate() {
        let req = create_with_fees(&mut w, 930 + i as u64, PROVER_FEE, SEAT_FEE).unwrap();
        w.svm.set_account(builders, gone).unwrap();
        let before = purses(&w);
        conclude(&mut w, req, &prover, End::Fulfilled, 930 + i as u32);
        let after = purses(&w);
        assert_eq!(
            [after[0] - before[0], after[1] - before[1], after[3] - before[3]],
            [PROVER_FEE, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT],
            "case {i}"
        );
        assert_eq!(w.data(&req)[rq::SETTLED], 1);
        assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), 0);
        w.svm.set_account(builders, saved.clone()).unwrap();
    }
}

/// `Settle` pays the builders' share the request stored when it was funded, not what the program
/// computes now: a request funded under another rate (written here into the account and its
/// escrow, as a request funded before an upgrade would hold them) pays that.
#[test]
fn settle_pays_the_share_stored_at_funding_not_the_current_rate() {
    let mut w = World::new();
    let prover = w.prover.insecure_clone();
    for (i, (on_prover, on_seat)) in [(12_345u64, 0u64), (2 * BUILDER_ON_PROVER, 3 * BUILDER_ON_SEAT), (0, 0)].into_iter().enumerate() {
        let req = create_with_fees(&mut w, 940 + i as u64, PROVER_FEE, SEAT_FEE).unwrap();
        let mut a = w.svm.get_account(&req).unwrap();
        a.data[rq::BUILDER_ON_PROVER..rq::BUILDER_ON_PROVER + 8].copy_from_slice(&on_prover.to_le_bytes());
        a.data[rq::BUILDER_ON_SEAT..rq::BUILDER_ON_SEAT + 8].copy_from_slice(&on_seat.to_le_bytes());
        w.svm.set_account(req, a).unwrap();
        let escrow = w.ix.pdas.escrow(&req);
        let mut e = w.svm.get_account(&escrow).unwrap();
        e.data[64..72].copy_from_slice(&(PROVER_FEE + SEAT_FEE + on_prover + on_seat).to_le_bytes());
        w.svm.set_account(escrow, e).unwrap();
        let before = purses(&w);
        conclude(&mut w, req, &prover, End::Fulfilled, 940 + i as u32);
        assert_eq!(gained(before, purses(&w)), [PROVER_FEE, SEAT_FEE, on_prover + on_seat, 0], "stored ({on_prover}, {on_seat})");
        assert_eq!(w.balance(&escrow), 0);
    }
}

/// For random fees and outcomes, everything escrowed is paid out: the prover's, the seat's, the
/// builders' and the requester's parts sum to the escrow, each part is what the table says, and
/// the builders' share is floored per fee.
#[test]
fn every_unit_escrowed_is_paid_out_for_random_fees() {
    let mut w = World::new();
    let mut a = w.svm.get_account(&w.requester_token).unwrap();
    a.data[64..72].copy_from_slice(&(1u64 << 62).to_le_bytes());
    w.svm.set_account(w.requester_token, a).unwrap();
    let prover = w.prover.insecure_clone();
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let edges = [0u64, 1, 19, 20, 21, 39, 40, 999, 1_000_001, 1 << 50];
    for i in 0..15u64 {
        let pick = |r: u64| if r.is_multiple_of(3) { edges[(r / 3 % edges.len() as u64) as usize] } else { r % (1 << (r % 52)) };
        let (pf, sf) = (pick(next()), pick(next()));
        let end = [End::Fulfilled, End::NoAnswer, End::Uncommitted, End::Unanswered][(i % 4) as usize];
        let total = rq::escrow_total(pf, sf).unwrap();
        let req = create_with_fees(&mut w, 950 + i, pf, sf).unwrap();
        let escrow = w.ix.pdas.escrow(&req);
        assert_eq!(w.balance(&escrow), total, "fees ({pf}, {sf})");
        let before = purses(&w);
        conclude(&mut w, req, &prover, end, 950 + i as u32);
        let got = gained(before, purses(&w));
        let (bp, bs) = (pf * 500 / 10_000, sf * 500 / 10_000);
        let want = match end {
            End::Fulfilled | End::Unanswered => [pf, sf, bp + bs, 0],
            End::NoAnswer => [0, 0, 0, total],
            _ => [0, 0, 0, total],
        };
        assert_eq!(got, want, "fees ({pf}, {sf}), {end:?}");
        assert_eq!(got.iter().sum::<u64>(), total, "fees ({pf}, {sf}), {end:?}: all of it");
        assert_eq!(w.balance(&escrow), 0);
    }
}

/// pqtlsn-feeds records a reading this program itself fulfilled, and pays a sponsorship's bounty
/// to the request's requester (`feeds.rs` refutes every check on byte-for-byte request images).
/// Needs the feeds program built for LiteSVM (`sol/client/tests/feeds.rs` says how).
#[test]
fn a_fulfilled_request_is_a_feeds_reading_and_earns_its_bounty() {
    use pqtlsn_feeds_read::{bounty, layout::latest as la, layout::sponsorship as sp};
    use pqtlsn_sol_client::feeds::{FeedsIx, Topic};
    let mut w = World::new();
    let feeds = Address::new_from_array([0xfe; 32]);
    let so = std::env::var_os("PQTLSN_FEEDS_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/litesvm/pqtlsn_feeds.so"));
    w.svm.add_program_from_file(feeds, so).expect("the feeds program built for LiteSVM");
    let f = FeedsIx { program: feeds, base: w.program };
    let topic = Topic { name: SERVER_NAME.to_vec(), template: template_bytes(), query_index: 0, query: price_query().encode(), max_skew_s: 3_600 };
    let payer = w.payer.pubkey();
    w.send("feeds create_topic", &[f.create_topic(payer, &topic)], &[]).unwrap();
    let t = f.topic(&topic);
    let funder = Keypair::new();
    w.svm.airdrop(&funder.pubkey(), 1_000_000_000).unwrap();
    let funder_token = token_acct(&mut w.svm, &funder.pubkey(), 1_000_000);
    let seat = w.seat;
    w.send("feeds sponsor", &[f.sponsor(funder.pubkey(), t, funder_token, 1, 10, 5_000, &[seat], 1_000_000)], &[&funder]).unwrap();
    let sponsorship = f.sponsorship(&t, &funder.pubkey(), 1);
    let req = happy(&mut w, 1, &canned::Spec::new(&http(&body_of(300))));
    let mut clock: solana_clock::Clock = w.svm.get_sysvar();
    clock.unix_timestamp += 120;
    w.svm.set_sysvar(&clock);
    let (kt, before) = (w.requester_token, w.balance(&w.requester_token));
    w.send("feeds record", &[f.record(payer, t, req, seat, kt, &[sponsorship])], &[]).unwrap();
    let latest = f.latest(&t, &seat);
    let l = w.data(&latest);
    assert_eq!(&l[la::VALUE..la::VALUE + usize::from(l[la::VALUE_LEN])], b"0.0421");
    assert_eq!(l[la::REQUEST..la::REQUEST + 32], req.to_bytes());
    let at = |d: &[u8], o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    let date = at(&l, la::DATE);
    assert_eq!(date, at(&w.data(&req), rq::RESULT_DATE));
    let created = at(&w.data(&sponsorship), sp::CREATED_UNIX) as i64;
    let (_, paid) = bounty::refresh(bounty::Slot { last_paid: created, banked: 0 }, 10, 5_000, clock.unix_timestamp, date, 3_600, u64::MAX);
    assert!(paid > 0);
    assert_eq!(w.balance(&kt) - before, paid, "the bounty, to the requester");
}

/// An earlier build of the program, for the in-place upgrade tests: `var` if set, else
/// `sol/target/deploy/upgrade/<file>`. `sol/DEPLOY.md` ("Upgrading") says how each is built.
fn upgrade_so(var: &str, file: &str) -> PathBuf {
    let p =
        std::env::var_os(var).map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/upgrade").join(file), PathBuf::from);
    assert!(p.exists(), "{} missing: build it as sol/DEPLOY.md \"Upgrading\" says, or set {var}", p.display());
    p
}

/// Review F2: requests funded under the previous request layout (v11 `PQSLREQB`, the program built
/// from 72b940e: `SOL_PQTLSN_PREV_SO`) are settled and closed by the current program after an
/// in-place upgrade at the same program id. Only settlement and the closes serve them: a concluded
/// one pays by its outcome; one released and not opened pays the seat and returns the prover fee
/// at once; one open, claimed or committed returns everything at once, the seat not logged. Every
/// escrow ends empty and every rent goes back.
#[test]
fn requests_of_the_previous_layout_settle_and_close_after_an_in_place_upgrade() {
    let mut w = World::new_legacy_from(upgrade_so("SOL_PQTLSN_PREV_SO", "pqtlsn_sol_program_v11.so"));
    w.legacy_create = true;
    let spec = canned::Spec::new(&http(&body_of(300)));
    let fulfilled = happy(&mut w, 1, &spec);
    let (released, _) = up_to_release(&mut w, 2, &spec);
    let committed = w.create_request(3, &price_query());
    let sats = [0x33; 32];
    let s3 = canned::session(&w.context(committed), sats, [3; 32], canned::records(&spec, &sats));
    w.commit(committed, &s3).unwrap();
    let claimed = w.create_request(4, &price_query());
    let (q, tpl) = (price_query().encode(), template_bytes());
    let open = w.create(&w.pool_terms(5, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)).unwrap();
    let all = [fulfilled, released, committed, claimed, open];
    for req in all {
        assert_eq!(&w.data(&req)[..8], b"PQSLREQB", "funded under v11");
        assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), ESCROWED);
    }

    // The upgrade, in place.
    w.svm.add_program_from_file(w.program, so_path()).unwrap();
    w.legacy_create = false;
    assert_ne!(rq::MAGIC, *b"PQSLREQB");
    let p = w.prover.insecure_clone();
    assert!(w.send("claim", &[w.ix.claim(p.pubkey(), open)], &[&p]).is_err(), "nothing but settlement serves a retired request");
    assert!(w.release(committed, &s3, 77).is_err(), "nor a release");
    assert!(w.open(released).is_err(), "nor an opening");

    let (b0, s0, p0, r0) = (w.built(), w.earned(), w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle(fulfilled).unwrap();
    assert_eq!(w.state(&fulfilled), rq::FULFILLED);
    assert_eq!(
        (w.balance(&w.prover_token) - p0, w.earned() - s0, w.built() - b0, w.balance(&w.requester_token) - r0),
        (PROVER_FEE, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT, 0),
        "fulfilled: as v11 pays"
    );
    // Before any deadline: nothing that was waiting can come any more.
    assert!(w.now().0 < u64::from_le_bytes(w.data(&released)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap()));
    let (b0, s0, r0) = (w.built(), w.earned(), w.balance(&w.requester_token));
    w.settle(released).unwrap();
    assert_eq!(w.state(&released), rq::RELEASED);
    assert_eq!(
        (w.earned() - s0, w.built() - b0, w.balance(&w.requester_token) - r0),
        (SEAT_FEE, BUILDER_ON_SEAT, PROVER_FEE + BUILDER_ON_PROVER),
        "released, unopened: the seat paid, the prover fee back"
    );
    for req in [committed, claimed, open] {
        let (b0, s0, p0, r0) = (w.built(), w.earned(), w.balance(&w.prover_token), w.balance(&w.requester_token));
        w.settle(req).unwrap();
        let d = w.data(&req);
        assert_eq!((d[rq::STATE], &d[rq::RESULT_CODE..rq::RESULT_CODE + 4]), (rq::EXPIRED, &rq::EXPIRED_RETIRED_LAYOUT.to_le_bytes()[..]));
        assert!(!w.last_logs.iter().any(|l| l.starts_with("Program data: ")), "no seat is logged silent");
        assert_eq!((w.built() - b0, w.earned() - s0, w.balance(&w.prover_token) - p0, w.balance(&w.requester_token) - r0), (0, 0, 0, ESCROWED));
        assert!(w.settle(req).is_err(), "settled once");
    }

    // The buffers back to the prover, then every request and escrow closed, rent to the payer.
    for req in [fulfilled, released, committed] {
        w.send("close_buffer", &[w.ix.close_buffer(req, w.prover.pubkey())], &[]).unwrap();
    }
    let r = w.requester.insecure_clone();
    let (payer, rt) = (w.payer.pubkey(), w.requester_token);
    for req in all {
        let escrow = w.ix.pdas.escrow(&req);
        assert_eq!(w.balance(&escrow), 0, "every unit paid out");
        let rent = w.lamports(&req) + w.lamports(&escrow);
        let before = w.lamports(&payer);
        w.send("close", &[w.ix.close_request(r.pubkey(), req, rt, payer)], &[&r]).unwrap();
        assert_eq!(w.lamports(&payer) + tx_fee(2), before + rent);
        assert!(w.data(&req).is_empty() && w.data(&escrow).is_empty());
    }
}

/// Kimi money F2: the DREGG mint is the build's (`SOL_PQTLSN_DREGG_MINT`), not stored per request,
/// so an in-place upgrade to a build with another mint (`SOL_PQTLSN_OTHER_MINT_SO`, the devnet test
/// mint's) freezes a funded escrow: `Settle` and `CloseRequest` refuse, the escrow untouched, until
/// a build with the old mint runs again. `sol/mainnet.py mints`, which preflight runs against the
/// deployed program, refuses that upgrade from the two binaries before it is made.
#[test]
fn an_upgrade_to_another_mint_freezes_funded_escrows_and_the_preflight_refuses_it() {
    let other = upgrade_so("SOL_PQTLSN_OTHER_MINT_SO", "pqtlsn_sol_program_other_mint.so");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mainnet.py");
    let mints = |running: &PathBuf, new: &PathBuf| {
        let mut c = std::process::Command::new("python3");
        c.env("PYTHONDONTWRITEBYTECODE", "1").arg(&script).arg("mints").arg(running).arg(new);
        c.output().unwrap().status.success()
    };
    assert!(mints(&so_path(), &so_path()), "the same mint");
    assert!(!mints(&so_path(), &other), "the preflight refuses another mint");

    let mut w = World::new();
    let spec = canned::Spec::new(&http(&body_of(300)));
    let fulfilled = happy(&mut w, 1, &spec);
    let escrow = w.ix.pdas.escrow(&fulfilled);
    assert_eq!(w.balance(&escrow), ESCROWED);
    // The upgrade made anyway: nothing pays out or closes.
    w.svm.add_program_from_file(w.program, &other).unwrap();
    let e = w.settle(fulfilled).unwrap_err();
    assert!(e.contains("InvalidAccountData") || e.contains("Custom("), "{e}");
    assert_eq!((w.data(&fulfilled)[rq::SETTLED], w.balance(&escrow)), (0, ESCROWED), "frozen, not paid");
    let r = w.requester.insecure_clone();
    let (payer, rt) = (w.payer.pubkey(), w.requester_token);
    assert!(w.send("close", &[w.ix.close_request(r.pubkey(), fulfilled, rt, payer)], &[&r]).is_err(), "nor closed");
    // A build with the old mint again: settled as it would have been.
    w.svm.add_program_from_file(w.program, so_path()).unwrap();
    let p0 = w.balance(&w.prover_token);
    w.settle(fulfilled).unwrap();
    assert_eq!((w.balance(&escrow), w.balance(&w.prover_token) - p0), (0, PROVER_FEE));
}

/// The builders' wallet of the build at `upgrade/pqtlsn_sol_program_other_builder.so`
/// (`SOL_PQTLSN_BUILDER` at its build): `[0xb2; 32]`.
const OTHER_BUILDER: &str = "D2ZcUbtpG5sKq7XLeB4YnpNnTGSptKCxTddoNeydzJQq";

/// Review F3: a request stores the builders' account it was funded against, so an in-place upgrade
/// to a build with another builders' wallet (`SOL_PQTLSN_OTHER_BUILDER_SO`) pays an already-funded
/// request's shares where they were escrowed for, and only requests funded after it to the new
/// wallet's account.
#[test]
fn an_upgrade_to_another_builders_wallet_does_not_redirect_funded_shares() {
    let mut w = World::new();
    let other_owner = Address::from_str_const(OTHER_BUILDER);
    assert_eq!(other_owner.to_bytes(), [0xb2; 32]);
    let other = pqtlsn_sol_client::associated_token(&other_owner, &dregg_mint());
    let image = token::associated_account(&dregg_mint(), &other_owner, 0);
    w.svm.set_account(other, Account { lamports: 10_000_000, data: image, owner: token_2022(), executable: false, rent_epoch: 0 }).unwrap();
    let req = happy(&mut w, 1, &canned::Spec::new(&http(&body_of(300))));
    assert_eq!(pqtlsn_sol_client::builder_token_of(&w.data(&req)), w.builder_token);
    let before = w.data(&req);

    w.svm.add_program_from_file(w.program, upgrade_so("SOL_PQTLSN_OTHER_BUILDER_SO", "pqtlsn_sol_program_other_builder.so")).unwrap();
    let to = |w: &World, b: Address| w.ix.settle_to(req, w.seat, w.prover_token, w.requester_token, w.seat_token, b);
    let e = w.send("settle", &[to(&w, other)], &[]).unwrap_err();
    assert!(e.contains("Custom(29)"), "the new build's account is not where these shares were escrowed for: {e}");
    let (b0, o0) = (w.built(), w.balance(&other));
    w.send("settle", &[to(&w, pqtlsn_sol_client::builder_token_of(&before))], &[]).unwrap();
    assert_eq!((w.built() - b0, w.balance(&other) - o0), (BUILDER_ON_PROVER + BUILDER_ON_SEAT, 0));

    // A request funded after the upgrade: the new build's account, which it stores.
    let (q, tpl) = (price_query().encode(), template_bytes());
    let terms = w.pool_terms(2, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW);
    let r = w.requester.insecure_clone();
    let mut ix = w.ix.create_request(w.payer.pubkey(), r.pubkey(), w.requester_token, w.seat, &terms);
    assert!(w.send("create_request", &[ix.clone()], &[&r]).unwrap_err().contains("Custom(29)"), "the old wallet's account");
    ix.accounts.last_mut().unwrap().pubkey = other;
    w.send("create_request", &[ix], &[&r]).unwrap();
    let req2 = w.ix.pdas.request(&r.pubkey(), 2);
    assert_eq!(pqtlsn_sol_client::builder_token_of(&w.data(&req2)), other);
}

// ---------------------------------------------------------------------------------------------
// The response check (`rq::CHECK`): FAULTED, and the pool prover's bond.

/// What a pool prover posts at the claim of a checked request: the seat fee and its builders' share.
const BOND: u64 = SEAT_FEE + BUILDER_ON_SEAT;

impl World {
    /// A pool request under `check`, claimed by the world's prover with its bond from its token
    /// account.
    fn create_checked(&mut self, nonce: u64, query: &Query, check: u8, pay: u8) -> Address {
        let (q, tpl) = (query.encode(), template_bytes());
        let terms = pqtlsn_sol_wire::ix::CreateRequest { check, prover_pay: pay, ..self.pool_terms(nonce, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) };
        let req = self.create(&terms).unwrap();
        let (p, pt) = (self.prover.insecure_clone(), self.prover_token);
        let before = self.balance(&pt);
        self.send("claim", &[self.ix.claim_bonded(p.pubkey(), req, pt, pt)], &[&p]).unwrap();
        assert_eq!(before - self.balance(&pt), BOND, "the claim posts the bond");
        assert_eq!(self.balance(&self.ix.pdas.escrow(&req)), ESCROWED + BOND);
        req
    }

    /// The balances settlement moves: the prover's, the requester's, the seat owner's, the
    /// builders', and `req`'s escrow.
    fn books(&self, req: &Address) -> [u64; 5] {
        [self.balance(&self.prover_token), self.balance(&self.requester_token), self.earned(), self.built(), self.balance(&self.ix.pdas.escrow(req))]
    }

    /// Settle `req` and return what each of the four was paid; every unit the escrow held is paid
    /// out (the escrow ends empty, nothing created or lost).
    fn settle_books(&mut self, req: Address, settle: impl FnOnce(&mut World, Address)) -> [u64; 4] {
        let b = self.books(&req);
        settle(self, req);
        let a = self.books(&req);
        let paid = [a[0] - b[0], a[1] - b[1], a[2] - b[2], a[3] - b[3]];
        assert_eq!(a[4], 0, "the escrow paid out");
        assert_eq!(paid.iter().sum::<u64>(), b[4], "the payments are what the escrow held");
        paid
    }
}

fn result_code(d: &[u8]) -> u32 {
    u32::from_le_bytes(d[rq::RESULT_CODE..rq::RESULT_CODE + 4].try_into().unwrap())
}

/// System-read F3: `Seal` names `R`, so a write an RPC endpoint reported and dropped leaves a
/// buffer the program refuses to seal, rather than one sealed, released and opened to a bad tag
/// (under the check FAULTED, the bond forfeited, against a prover whose check passed every record
/// it meant to commit). The missing write, then the same seal, commits and fulfils.
#[test]
fn a_seal_names_its_records_so_a_dropped_write_is_refused_not_sealed() {
    let mut w = World::new();
    let both = rq::CHECK_TAGS | rq::CHECK_CLOSE;
    let mut spec = canned::Spec { close_notify: true, ..canned::Spec::new(&http(&body_of(4000))) };
    spec.record_size = 3000;
    let req = w.create_checked(600, &price_query(), both, rq::PAY_ON_ANSWER);
    let sats = [0x61; 32];
    let s = canned::session(&w.context(req), sats, [0x61; 32], canned::records(&spec, &sats));
    let p = w.prover.insecure_clone();
    let buf = s.buffer();
    let ix = w.ix.commit(p.pubkey(), req, w.seat, &s.statement.to_bytes(), buf.len() as u32);
    w.send("commit", &w.with_buffer(req, buf.len(), &p, ix), &[&p]).unwrap();
    let ws = writes(&buf, if w.v1 { WRITE_BYTES_V1 } else { WRITE_BYTES });
    // A write inside a record: the buffer without it still tiles (only a tag fails), so nothing
    // but `R` tells it from the records.
    let dropped = (0..ws.len())
        .find(|&i| {
            let (off, bytes) = ws[i];
            let mut holed = buf.clone();
            holed[off as usize..off as usize + bytes.len()].fill(0);
            pqtlsn_sol_wire::records::tile(&holed).is_some()
        })
        .expect("a write inside a record");
    for (i, &(off, bytes)) in ws.iter().enumerate() {
        if i != dropped {
            w.send_paid("write", &[w.ix.write(p.pubkey(), req, off, bytes)], &p, &[]).unwrap();
        }
    }
    let e = w.seal(req, &s, &p).unwrap_err();
    assert!(e.contains("Custom(31)"), "a buffer missing a write: {e}");
    assert_eq!(w.state(&req), rq::CLAIMED, "nothing sealed");
    let (off, bytes) = ws[dropped];
    w.send_paid("write", &[w.ix.write(p.pubkey(), req, off, bytes)], &p, &[]).unwrap();
    w.seal(req, &s, &p).unwrap();
    w.release(req, &s, 600).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// Item 1 (response check, `rq::CHECK`): every outcome of a checked pool request, opened from
/// what its prover committed, and what settlement pays. A committed record the prover's commit rule
/// refuses (a bad tag, a fatal alert, padding, a record after `close_notify`, under `CHECK_CLOSE`
/// no `close_notify`) is FAULTED: the prover fee and the bond to the requester, the seat paid for
/// its release, so the requester recovers everything it escrowed. What the server itself sent behind
/// valid tags (a malformed handshake message, records after its `KeyUpdate`) and a truncation
/// without `CHECK_CLOSE` stay NO_ANSWER, the bond back to the prover; so does every other outcome.
#[test]
fn a_checked_request_faults_only_what_the_prover_committed_against_its_check() {
    use rq::faulted::*;
    let mut w = World::new();
    let both = rq::CHECK_TAGS | rq::CHECK_CLOSE;
    let mut spec = canned::Spec::new(&http(&body_of(600)));
    spec.record_size = 200;
    let closed = canned::Spec { close_notify: true, ..spec.clone() };
    use canned::seal;
    type Records = fn(&canned::Spec, &canned::Spec, &[u8; 32]) -> Vec<Vec<u8>>;
    let cases: [(&str, u8, Records, u8, u32); 10] = [
        ("honest, through close_notify", both, |_, c, s| canned::records(c, s), rq::FULFILLED, 0),
        (
            "a flipped tag bit",
            rq::CHECK_TAGS,
            |_, c, s| {
                let mut r = canned::records(c, s);
                let n = r[1].len();
                r[1][n - 1] ^= 0x80;
                r
            },
            rq::FAULTED,
            1 << 8 | BAD_TAG,
        ),
        ("a fatal alert", rq::CHECK_TAGS, |_, _, s| vec![seal(s, 0, &[2, 40], 21, 0)], rq::FAULTED, ALERT),
        ("a padded record", rq::CHECK_TAGS, |p, _, s| canned::records(&canned::Spec { padding: 3, ..p.clone() }, s), rq::FAULTED, PADDED),
        (
            "a record after close_notify",
            rq::CHECK_TAGS,
            |_, c, s| {
                let mut r = canned::records(c, s);
                r.push(seal(s, r.len() as u64, b"more", 23, 0));
                r
            },
            rq::FAULTED,
            5 << 8 | AFTER_CLOSE,
        ),
        ("no close_notify where one is required", both, |p, _, s| canned::records(p, s), rq::FAULTED, 3 << 8 | NO_CLOSE),
        (
            "truncated, no close_notify required",
            rq::CHECK_TAGS,
            |p, _, s| {
                let mut r = canned::records(p, s);
                r.pop();
                r
            },
            rq::NO_ANSWER,
            0x100 | 7,
        ),
        (
            "a malformed handshake message from the server",
            both,
            |_, _, s| vec![seal(s, 0, &[99, 0, 0, 1, 0], 22, 0), seal(s, 1, b"x", 23, 0), seal(s, 2, b"y", 23, 0), seal(s, 3, &[1, 0], 21, 0)],
            rq::NO_ANSWER,
            0x100 | 4,
        ),
        (
            "a KeyUpdate, then records under the old key",
            both,
            |_, _, s| {
                let body = http("{\"data\":{\"price\":3}}");
                vec![seal(s, 0, &body[..20], 23, 0), seal(s, 1, &[24, 0, 0, 1, 0], 22, 0), seal(s, 2, &body[20..], 23, 0), seal(s, 3, &[1, 0], 21, 0)]
            },
            rq::NO_ANSWER,
            // `open::fault::STALE_KEY`: the server's, not the prover's.
            0x100 | 8,
        ),
        (
            "a whole 404, paid only on a match",
            both,
            |_, _, s| {
                let resp = b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
                canned::records(&canned::Spec { close_notify: true, ..canned::Spec::new(resp) }, s)
            },
            rq::UNANSWERED,
            5,
        ),
    ];
    for (i, (what, check, records, state, code)) in cases.into_iter().enumerate() {
        let nonce = 400 + i as u64;
        let pay = if state == rq::UNANSWERED { rq::PAY_ON_MATCH } else { rq::PAY_ON_ANSWER };
        let req = w.create_checked(nonce, &price_query(), check, pay);
        let sats = [0xc0 ^ i as u8; 32];
        let s = canned::session(&w.context(req), sats, [nonce as u8; 32], records(&spec, &closed, &sats));
        w.commit(req, &s).unwrap();
        w.release(req, &s, 400 + i as u32).unwrap();
        w.open(req).unwrap();
        let d = w.data(&req);
        assert_eq!((d[rq::STATE], result_code(&d)), (state, code), "{what}");
        assert_eq!(rq::bond_posted(&d), Some(true), "{what}: the bond waits for settlement");
        let paid = w.settle_books(req, |w, req| {
            w.settle(req).unwrap();
        });
        // [prover, requester, seat owner, builders]
        let want = match state {
            rq::FULFILLED => [PROVER_FEE + BOND, 0, SEAT_FEE, BUILDER_ON_PROVER + BUILDER_ON_SEAT],
            rq::FAULTED => [0, PROVER_FEE + BUILDER_ON_PROVER + BOND, SEAT_FEE, BUILDER_ON_SEAT],
            _ => [BOND, PROVER_FEE + BUILDER_ON_PROVER, SEAT_FEE, BUILDER_ON_SEAT],
        };
        assert_eq!(paid, want, "{what}");
        if state == rq::FAULTED {
            // The requester paid the seat fee and its share; the bond is exactly that.
            assert_eq!(paid[1], ESCROWED + BOND - SEAT_FEE - BUILDER_ON_SEAT, "{what}: the requester made whole");
        }
    }
}

/// The bond on the outcomes nobody but the chain's clock reaches, and at a lapsed claim: back to
/// whoever posted it, every time (only FAULTED forfeits it). A lapsed claim's bond returns in the
/// `Claim` that takes the request, or at the `Settle` that reopens it.
#[test]
fn the_bond_returns_on_expiry_unopened_settlement_and_a_lapsed_claim() {
    let mut w = World::new();
    let both = rq::CHECK_TAGS | rq::CHECK_CLOSE;
    let spec = canned::Spec { close_notify: true, ..canned::Spec::new(&http("{\"data\":{\"price\":5}}")) };

    // Claimed, nothing committed by the deadline.
    let req = w.create_checked(500, &price_query(), both, rq::PAY_ON_ANSWER);
    w.svm.warp_to_slot(w.now().0 + DEADLINE_IN + 1);
    let paid = w.settle_books(req, |w, req| {
        w.settle(req).unwrap();
    });
    assert_eq!((w.state(&req), result_code(&w.data(&req))), (rq::EXPIRED, rq::EXPIRED_UNCOMMITTED));
    assert_eq!(paid, [BOND, ESCROWED, 0, 0], "uncommitted");

    // Committed, the seat silent.
    let req = w.create_checked(501, &price_query(), both, rq::PAY_ON_ANSWER);
    let sats = [0xd1; 32];
    let s = canned::session(&w.context(req), sats, [1; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    let paid = w.settle_books(req, |w, req| {
        w.settle_late(req).unwrap();
    });
    assert_eq!(result_code(&w.data(&req)), rq::EXPIRED_SEAT_SILENT);
    assert_eq!(paid, [BOND, ESCROWED, 0, 0], "the seat silent");

    // Released, opened by nobody within the grace: the seat paid, the prover fee and bond back.
    let req = w.create_checked(502, &price_query(), both, rq::PAY_ON_ANSWER);
    let sats = [0xd2; 32];
    let s = canned::session(&w.context(req), sats, [2; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s, 502).unwrap();
    let end = w.release_end(&req) + rq::OPEN_GRACE;
    w.svm.warp_to_slot(end + 1);
    let paid = w.settle_books(req, |w, req| {
        w.settle(req).unwrap();
    });
    assert_eq!(w.state(&req), rq::RELEASED);
    assert_eq!(paid, [BOND, PROVER_FEE + BUILDER_ON_PROVER, SEAT_FEE, BUILDER_ON_SEAT], "released, unopened");

    // A lapsed claim: a second prover's claim returns the first one's bond and posts its own.
    let req = w.create_checked(503, &price_query(), both, rq::PAY_ON_ANSWER);
    let p = w.prover.insecure_clone();
    let second = Keypair::new();
    w.svm.airdrop(&second.pubkey(), 1_000_000_000).unwrap();
    let second_token = token_acct(&mut w.svm, &second.pubkey(), 10 * BOND);
    let escrow = w.ix.pdas.escrow(&req);
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    let unbonded = w.ix.claim(second.pubkey(), req);
    let e = w.send("claim", &[unbonded], &[&second]).unwrap_err();
    assert!(e.contains("NotEnoughAccountKeys"), "{e}");
    let wrong = w.ix.claim_bonded(second.pubkey(), req, second_token, second_token);
    assert!(w.send("claim", &[wrong], &[&second]).is_err(), "the lapsed bond goes only to the lapsed claimant");
    let (p0, s0) = (w.balance(&w.prover_token), w.balance(&second_token));
    w.send("claim", &[w.ix.claim_bonded(second.pubkey(), req, second_token, w.prover_token)], &[&second]).unwrap();
    assert_eq!((w.balance(&w.prover_token) - p0, s0 - w.balance(&second_token), w.balance(&escrow)), (BOND, BOND, ESCROWED + BOND));
    // The second lapses too, and `Settle` reopens the request, the bond back to it.
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    let s1 = w.balance(&second_token);
    w.send("settle", &[w.ix.settle(req, w.seat, second_token, w.requester_token, w.seat_token)], &[]).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED], rq::bond_posted(&d)), (rq::OPEN, 0, Some(false)), "reopened");
    assert_eq!((w.balance(&second_token) - s1, w.balance(&escrow)), (BOND, ESCROWED));
    // And the next claim, of an open request, takes the bond without a lapsed one to return.
    let (p1, pt) = (w.balance(&w.prover_token), w.prover_token);
    w.send("claim", &[w.ix.claim_bonded(p.pubkey(), req, pt, pt)], &[&p]).unwrap();
    assert_eq!((p1 - w.balance(&w.prover_token), w.balance(&escrow)), (BOND, ESCROWED + BOND));
}

/// Kimi money F3: under the check with no seat fee the bond is zero, and a lapsed claimant holding
/// no DREGG account does not hold up the stock replacement claim (`claim_for`), which names the
/// lapsed key's associated account whether it exists or not.
#[test]
fn a_zero_bond_lapsed_claim_needs_no_token_account_to_be_replaced() {
    let mut w = World::new();
    let (q, tpl) = (price_query().encode(), template_bytes());
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        check: rq::CHECK_TAGS | rq::CHECK_CLOSE,
        seat_fee: 0,
        ..w.pool_terms(504, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)
    };
    let req = w.create(&terms).unwrap();
    assert_eq!(rq::bond(&w.data(&req)), Some(0));
    let ghost = Keypair::new();
    w.svm.airdrop(&ghost.pubkey(), 1_000_000_000).unwrap();
    let ix = w.ix.claim_for(ghost.pubkey(), req, &w.data(&req)).unwrap();
    w.send("claim", &[ix], &[&ghost]).unwrap();
    assert_eq!(rq::bond_posted(&w.data(&req)), Some(true));
    w.svm.warp_to_slot(w.now().0 + CLAIM_WINDOW + 1);
    let p = w.prover.insecure_clone();
    let ix = w.ix.claim_for(p.pubkey(), req, &w.data(&req)).unwrap();
    assert!(w.svm.get_account(&ix.accounts[6].pubkey).is_none(), "the lapsed key has no DREGG account");
    w.send("claim", &[ix], &[&p]).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], &d[rq::SUBMITTER..rq::SUBMITTER + 32]), (rq::CLAIMED, p.pubkey().as_ref()));
}

/// The check's policy is fixed at creation and is one the table takes (`combos::request`); a
/// self-proving requester posts no bond, and a FAULTED request of its own pays as NO_ANSWER does:
/// it faults only against itself.
#[test]
fn a_check_is_a_known_policy_and_a_self_proving_requester_faults_against_itself() {
    let mut w = World::new();
    let (q, tpl) = (price_query().encode(), template_bytes());
    for (check, nonce) in [(rq::CHECK_CLOSE, 600), (4, 601), (0xff, 602)] {
        let e = w.create(&pqtlsn_sol_wire::ix::CreateRequest { check, ..w.pool_terms(nonce, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW) }).unwrap_err();
        assert!(e.contains("Custom(26)"), "check {check}: {e}");
    }
    // A self-proving request under the check: no claim, no bond; a bad tag it commits faults.
    let r = w.requester.insecure_clone();
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        prover_fee: 0,
        claim_window: 0,
        mode: rq::MODE_SELF,
        check: rq::CHECK_TAGS,
        template_bytes: &[],
        ..w.pool_terms(603, &q, &[], DEADLINE_IN, 0)
    };
    let req = w.create(&terms).unwrap();
    let d = w.data(&req);
    assert_eq!((rq::check(&d), rq::bond(&d), rq::bond_posted(&d)), (Some(rq::CHECK_TAGS), Some(0), Some(false)));
    assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), SEAT_FEE + BUILDER_ON_SEAT);
    let sats = [0xe3; 32];
    let mut records = canned::records(&canned::Spec { close_notify: true, ..canned::Spec::new(&http("{\"data\":{\"price\":6}}")) }, &sats);
    let n = records[0].len();
    records[0][n - 1] ^= 1;
    let mut ctx = w.context(req);
    ctx.submitter = r.pubkey().to_bytes();
    let s = canned::session(&ctx, sats, [3; 32], records);
    w.commit_by(req, &s, &r).unwrap();
    w.release(req, &s, 603).unwrap();
    w.open(req).unwrap();
    assert_eq!((w.state(&req), result_code(&w.data(&req))), (rq::FAULTED, rq::faulted::BAD_TAG));
    let paid = w.settle_books(req, |w, req| {
        w.settle(req).unwrap();
    });
    assert_eq!(paid, [0, 0, SEAT_FEE, BUILDER_ON_SEAT], "as NO_ANSWER: the seat paid for its release");

    // System-read F5: a split asking the server to update its keys is refused under the check
    // (the server would answer under the next secret, which the check never reads); the same
    // tail without the ask commits.
    use pqtlsn_sol_wire::statement::{SPLIT_PROVER_TAIL, SPLIT_PROVER_TAIL_ASK};
    for (nonce, split, ok) in [(604u64, SPLIT_PROVER_TAIL_ASK, false), (605, SPLIT_PROVER_TAIL, true)] {
        let terms = pqtlsn_sol_wire::ix::CreateRequest {
            prover_fee: 0,
            claim_window: 0,
            mode: rq::MODE_SELF,
            shape: rq::SHAPE_PROVER_TAIL,
            check: rq::CHECK_TAGS,
            template_bytes: &[],
            ..w.pool_terms(nonce, &q, &[], DEADLINE_IN, 0)
        };
        let req = w.create(&terms).unwrap();
        let sats = [nonce as u8; 32];
        let records = canned::records(&canned::Spec { close_notify: true, ..canned::Spec::new(&http("{\"data\":{\"price\":6}}")) }, &sats);
        let mut ctx = w.context(req);
        ctx.submitter = r.pubkey().to_bytes();
        let mut s = canned::session(&ctx, sats, [nonce as u8; 32], records);
        s.statement.split = split;
        let got = w.commit_by(req, &s, &r);
        if ok {
            got.unwrap();
        } else {
            let e = got.unwrap_err();
            assert!(e.contains("Custom(26)"), "split {split}: {e}");
        }
    }
}

/// Settlement conserves the escrow and the bond for any amounts: over random fees and outcomes
/// (fulfilled, faulted, no answer, expired uncommitted), every unit escrowed and bonded is paid out,
/// the bond goes to the requester only on FAULTED, and the prover's net is its fee less nothing but
/// a forfeited bond.
#[test]
fn settlement_pays_out_exactly_the_escrow_and_the_bond_for_random_amounts() {
    let mut w = World::new();
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let spec = canned::Spec { close_notify: true, ..canned::Spec::new(&http("{\"data\":{\"price\":7}}")) };
    for i in 0..12u64 {
        let (prover_fee, seat_fee) = (next() % 2_000_000, next() % 2_000_000);
        let outcome = i % 4;
        let nonce = 700 + i;
        let (q, tpl) = (price_query().encode(), template_bytes());
        let terms = pqtlsn_sol_wire::ix::CreateRequest {
            prover_fee,
            seat_fee,
            check: rq::CHECK_TAGS,
            ..w.pool_terms(nonce, &q, &tpl, DEADLINE_IN, CLAIM_WINDOW)
        };
        let req = w.create(&terms).unwrap();
        let escrowed = rq::escrow_total(prover_fee, seat_fee).unwrap();
        let bond = seat_fee + rq::builder_share(seat_fee);
        assert_eq!(rq::bond(&w.data(&req)), Some(bond));
        let (p, pt) = (w.prover.insecure_clone(), w.prover_token);
        let p_before = w.balance(&pt);
        w.send("claim", &[w.ix.claim_bonded(p.pubkey(), req, pt, pt)], &[&p]).unwrap();
        assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), escrowed + bond);
        if outcome == 3 {
            w.svm.warp_to_slot(w.now().0 + DEADLINE_IN + 1);
        } else {
            let sats = [0xf0 ^ i as u8; 32];
            let mut records = canned::records(&spec, &sats);
            match outcome {
                1 => {
                    let n = records[0].len();
                    records[0][n - 1] ^= 1;
                }
                2 => records = vec![seal_bad_handshake(&sats)],
                _ => {}
            }
            let s = canned::session(&w.context(req), sats, [i as u8; 32], records);
            w.commit(req, &s).unwrap();
            w.release(req, &s, 700 + i as u32).unwrap();
            w.open(req).unwrap();
        }
        let paid = w.settle_books(req, |w, req| {
            w.settle(req).unwrap();
        });
        let state = w.state(&req);
        assert_eq!(state, [rq::FULFILLED, rq::FAULTED, rq::NO_ANSWER, rq::EXPIRED][outcome as usize], "case {i}");
        assert_eq!(paid.iter().sum::<u64>(), escrowed + bond, "case {i}: every unit escrowed and bonded");
        let prover_net = w.balance(&pt) as i128 - p_before as i128;
        let want_net = match state {
            rq::FULFILLED => prover_fee as i128,
            rq::FAULTED => -(bond as i128),
            _ => 0,
        };
        assert_eq!(prover_net, want_net, "case {i}: the prover's net");
        let requester_gets = paid[1];
        if state == rq::FAULTED {
            assert_eq!(requester_gets, escrowed + bond - seat_fee - rq::builder_share(seat_fee), "case {i}: whole");
        }
    }
}

/// A malformed handshake message the server sent, behind a valid tag: record 0 of a stream that
/// then ends in `close_notify`.
fn seal_bad_handshake(sats: &[u8; 32]) -> Vec<u8> {
    canned::seal(sats, 0, &[99, 0, 0, 1, 0], 22, 0)
}

/// What `pqtlsn-sol commit` and `pqtlsn-sol settle --close` send, against the program, as v1 and
/// as legacy transactions. The upload plan ([`pqtlsn_sol_client::plan_upload`]): `Commit`, the
/// response and `Seal` in one transaction when they fit, otherwise in three stages whose middle
/// writes land in any order (here last first); either way the request ends committed to the very
/// response, the seat's release lands and the answer opens. Then the requester's `Settle`,
/// `CloseBuffer` and `CloseRequest` in one transaction: the prover and the seat are paid, and
/// the request and its buffer are gone, their rent returned.
#[test]
fn the_planned_upload_and_the_one_transaction_close_do_what_the_separate_steps_do() {
    use pqtlsn_sol_client::{legacy_size, plan_upload, v1_size};
    for v1 in [true, false] {
        let mut w = World::new();
        w.v1 = v1;
        for (i, size) in [200usize, 6 * 1024, 16 * 1024].into_iter().enumerate() {
            let what = format!("v1 {v1}, a body of {size} B");
            let nonce = 900 + i as u64;
            let resp = http(&body_of(size));
            let spec = canned::Spec::new(&resp);
            let req = w.create_request(nonce, &price_query());
            let sats = [nonce as u8 ^ 0x5c; 32];
            let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&spec, &sats));
            let (p, buf) = (w.prover.insecure_clone(), s.buffer());
            let me = p.pubkey();
            let head = w.with_buffer(req, buf.len(), &p, w.ix.commit(me, req, w.seat, &s.statement.to_bytes(), buf.len() as u32));
            let seal = w.ix.seal(me, req, &s.pad, &s.salt, &buf);
            let plan = {
                let ix = &w.ix;
                let fits = |ixs: &[Instruction]| if v1 { v1_size(ixs, &me) <= V1_MAX } else { legacy_size(ixs, &me) <= 1232 };
                plan_upload(&head, &seal, &buf, if v1 { WRITE_BYTES_V1 } else { WRITE_BYTES }, |o, b| ix.write(me, req, o, b), fits)
            };
            // One transaction for the small response in a v1 transaction; the large one needs all
            // three stages (head, middle writes, seal) in either kind.
            match (v1, size) {
                (true, 200) => assert_eq!(plan.len(), 1, "{what}: stages"),
                (_, 16_384) => assert_eq!((plan.len(), plan[1].len() > 1), (3, true), "{what}: stages"),
                _ => assert!(plan.len() <= 3, "{what}: stages"),
            }
            for stage in &plan {
                for (label, ixs) in stage.iter().rev() {
                    w.send_paid(label, ixs, &p, &[]).unwrap_or_else(|e| panic!("{what}: {e}"));
                }
            }
            assert_eq!(w.state(&req), rq::COMMITTED, "{what}");
            assert_eq!(w.data(&req)[rq::RESP_COMMIT..rq::RESP_COMMIT + 32], s.resp_commit, "{what}: the commitment is this response's");
            w.release(req, &s, 10 + i as u32).unwrap();
            w.open(req).unwrap();
            assert_eq!(w.state(&req), rq::FULFILLED, "{what}");

            let r = w.requester.insecure_clone();
            let (d, buffer) = (w.data(&req), w.buffer_of(req));
            let mut ixs = vec![w.ix.settle(req, w.seat, w.prover_token, w.requester_token, w.seat_token)];
            ixs.extend(w.ix.close_settled(r.pubkey(), req, &d, w.requester_token).unwrap());
            assert_eq!(ixs.len(), 3, "{what}: settle, close the buffer, close the request");
            let (prover, seat) = (w.balance(&w.prover_token), w.balance(&w.seat_token));
            let (rent, buffer_rent, submitter) = (w.lamports(&req), w.lamports(&buffer), w.lamports(&me));
            assert!(rent > 0 && buffer_rent > 0);
            w.send("settle+close", &ixs, &[&r]).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(w.balance(&w.prover_token) > prover && w.balance(&w.seat_token) > seat, "{what}: the prover and the seat are paid");
            assert_eq!((w.lamports(&req), w.lamports(&buffer)), (0, 0), "{what}: the request and its buffer are closed");
            assert_eq!(w.lamports(&me), submitter + buffer_rent, "{what}: the buffer's rent back to its submitter");
        }
    }
}

/// The seat's release with the first `Open` in the same transaction (`Ix::release_and_open`, what
/// `pqtlsn-sol release` sends): a response within `open_budget_after_release` is concluded by that
/// one transaction; a larger one is left RELEASED with its first bytes opened (the room kept for
/// the release is enough at the largest budget) and the usual opens conclude it. The outcome is
/// the one the separate steps reach, and a release the program refuses lands nothing of the pair.
#[test]
fn the_release_carries_the_first_open() {
    use pqtlsn_sol_client::{legacy_size, open_budget_after_release, v1_size};
    let result = |d: &[u8]| {
        (d[rq::STATE], d[rq::RESULT_KIND], d[rq::RESULT_CODE..rq::RESULT_CODE + 4].to_vec(), d[rq::RESULT_VALUE..rq::RESULT_VALUE + 128].to_vec())
    };
    for v1 in [true, false] {
        let mut w = World::new();
        w.v1 = v1;
        for (i, size) in [200usize, 12 * 1024, 32 * 1024].into_iter().enumerate() {
            let what = format!("v1 {v1}, a body of {size} B");
            let nonce = 300 + i as u64;
            let resp = http(&body_of(size));
            let spec = canned::Spec::new(&resp);
            let req = w.create_request(nonce, &price_query());
            let sats = [nonce as u8 ^ 0x5c; 32];
            let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&spec, &sats));
            w.commit(req, &s).unwrap();
            let rel = w.seat_release(req, &s);
            let leaf = nonce as u32 * 2;
            let sig = seat_key().sign(leaf, &rel.digest(&Keccak256), &[leaf as u8; 20]).unwrap();
            let me = w.payer.pubkey();
            let pair = |w: &World, masked: &[u8; 32]| {
                w.ix.release_and_open(me, req, w.seat, masked, &sig, &w.data(&req)).expect("a committed request names its buffer")
            };
            let both = pair(&w, &rel.masked);
            let fits = if v1 { v1_size(&both, &me) <= V1_MAX } else { legacy_size(&both, &me) <= 1232 };
            assert!(fits, "{what}: the release and an open fit one transaction");
            // Another masked secret under the same signature: the release is refused and the
            // open with it, so the request stays committed.
            let mut wrong = rel.masked;
            wrong[0] ^= 1;
            assert!(w.send("release+open", &pair(&w, &wrong), &[]).is_err(), "{what}: a wrong release");
            assert_eq!(w.state(&req), rq::COMMITTED, "{what}: nothing of a refused pair landed");
            let cu = w.send("release+open", &both, &[]).unwrap_or_else(|e| panic!("{what}: {e}"));
            let whole = s.buffer().len() <= open_budget_after_release(1) as usize;
            assert_eq!(w.state(&req), if whole { rq::FULFILLED } else { rq::RELEASED }, "{what}: {cu} CU");
            assert_eq!(w.open(req).unwrap() == 0, whole, "{what}: opens after the seat's transaction");
            // The same response through the separate steps, as another request.
            let twin = happy(&mut w, nonce + 10, &spec);
            assert_eq!(result(&w.data(&req)), result(&w.data(&twin)), "{what}: the outcome of the separate steps");
            assert_eq!(w.state(&req), rq::FULFILLED, "{what}");
            println!("{what}: release+open {cu} CU, buffer {} B", s.buffer().len());
        }
    }
}
