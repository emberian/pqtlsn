//! sol-pqtlsn end to end in LiteSVM: the program built for SBF v3 (`cargo-build-sbf --arch v3` in
//! `sol/program`, or `SOL_PQTLSN_SO`), a DREGG-shaped Token-2022 mint, a seat with a real Jorts
//! Everyday80 key, and canned sessions sealed with real ChaCha20-Poly1305.
//! Measures compute units and transaction bytes per instruction and per response size, and
//! refutes the program on the plan's attacks.

mod common;
use common::*;

use litesvm::LiteSVM;
use pqtlsn_crypto::keccak::Keccak256;
use pqtlsn_sol_client::consumer::ConsumerIx;
use pqtlsn_sol_client::{canned, pda, program_data, token, Ix, DREGG_MINT_MAINNET, OPEN_BUDGET, TOKEN_2022};
use pqtlsn_sol_extract::{Query, Seg, TYPE_NUMBER};
use pqtlsn_sol_seat::chain::base58;
use pqtlsn_sol_seat::commit::{self, Commitment};
use pqtlsn_sol_seat::jorts::JortsKey;
use pqtlsn_sol_seat::soltx::{self, LEGACY_MAX, V1_MAX};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::ix;
use pqtlsn_sol_wire::release::{Endorsement, ENDORSEMENT_LEN};
use pqtlsn_wire::statement::{NotaryPosition, Release, Resumed, Shared, Statement, ENGINE_ASYMMETRIC};
use pqtlsn_wire::{digest, Keccak};
use solana_account::Account;
use solana_keypair::Keypair;
use solana_transaction::versioned::VersionedTransaction;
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
const SEAT_EXPIRY: u64 = 1_000_000;
/// The seats' link key as their accounts name it (Keccak-256 of an ML-DSA-87 key; no session
/// runs here, so no key is behind it).
const LINK_KEY: [u8; 32] = [0x1c; 32];

/// Lamports a transaction of `signatures` signatures costs its fee payer.
const fn tx_fee(signatures: u64) -> u64 {
    5_000 * signatures
}

/// `ixs` after a compute-unit limit of the most a transaction may ask, as every legacy transaction
/// here asks unless it is sent as a client sends it ([`World::send_asking`]).
fn with_cu_limit(ixs: &[Instruction]) -> Vec<Instruction> {
    with_limit(ixs, soltx::CU_MAX)
}

/// `ixs` after a compute-unit limit of `limit`.
fn with_limit(ixs: &[Instruction], limit: u32) -> Vec<Instruction> {
    let [limit, _] = soltx::compute_budget(limit, 0);
    [&[limit][..], ixs].concat()
}

/// The Jorts key of [`World::new`]'s seat.
fn seat_key() -> &'static JortsKey {
    static K: OnceLock<JortsKey> = OnceLock::new();
    K.get_or_init(|| JortsKey::generate([1; 32], [0x40; 20], 10))
}

/// Another Jorts key, for a second seat (another operator's) or a rotation.
fn other_key() -> &'static JortsKey {
    static K: OnceLock<JortsKey> = OnceLock::new();
    K.get_or_init(|| JortsKey::generate([2; 32], [0x41; 20], 10))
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

/// The builders' wallet the tests' builds pay (mainnet's).
const BUILDER: Address = pqtlsn_sol_wire::base58_32(rq::BUILDER_OWNER_MAINNET.as_bytes());

struct World {
    svm: Svm,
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
    /// The last leaf of the world's seat an endorsement took ([`World::leaf`]); they start at 100,
    /// clear of the leaves the rotation tests sign with by number.
    leaves: u32,
}

/// The example consumer as the LiteSVM tests load it (`PQTLSN_CONSUMER_SO`, else the CI build's
/// place).
fn consumer_so() -> PathBuf {
    std::env::var_os("PQTLSN_CONSUMER_SO")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/litesvm/pqtlsn_sol_consumer.so"), PathBuf::from)
}

fn so_path() -> PathBuf {
    std::env::var_os("SOL_PQTLSN_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/pqtlsn_sol_program.so"))
}

fn token_acct(svm: &mut Svm, owner: &Address, amount: u64) -> Address {
    let a = unique();
    svm.set_account(a, account(&TOKEN_2022, 10_000_000, token::account(&DREGG_MINT_MAINNET, owner, amount))).unwrap();
    a
}

impl World {
    /// The program built at `so` loaded (this tree's, or an earlier build upgraded in place later),
    /// accounts funded, no seat yet.
    fn bare_from(so: PathBuf) -> Self {
        let mut svm = Svm(LiteSVM::new());
        let program = [0x9d; 32];
        svm.add_program_from_file(program, &so).unwrap_or_else(|e| panic!("load the SBF program {}: {e:?}", so.display()));
        let mut clock: solana_clock::Clock = svm.get_sysvar();
        clock.slot = 1_000;
        clock.unix_timestamp = START_UNIX;
        svm.set_sysvar(&clock);
        let mint = DREGG_MINT_MAINNET;
        svm.set_account(mint, account(&TOKEN_2022, 10_000_000, token::mint(&mint, 10_000_000_000))).unwrap();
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
        let ix = Ix::new(program, mint, BUILDER);
        let builder_token = ix.builder_token();
        let image = token::associated_account(&mint, &BUILDER, 0);
        svm.set_account(builder_token, account(&TOKEN_2022, 10_000_000, image)).unwrap();
        let server_id = digest::server_id(&Keccak256, SERVER_NAME, &SPKI).unwrap();
        let seat = ix.pdas.seat(&seat_owner.pubkey(), &GENESIS, &seat_key().public_key(), 10, SEAT_EXPIRY, &LINK_KEY);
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
            leaves: 99,
        }
    }

    fn new() -> Self {
        Self::new_from(so_path())
    }

    /// [`World::new`] with the program built at `so`.
    fn new_from(so: PathBuf) -> Self {
        let mut w = Self::bare_from(so);
        let o = w.seat_owner.insecure_clone();
        w.send("create_seat", &[w.ix.create_seat(o.pubkey(), &GENESIS, &seat_key().public_key(), 10, SEAT_EXPIRY, &LINK_KEY)], &[&o]).unwrap();
        w
    }

    fn send(&mut self, label: &str, ixs: &[Instruction], extra: &[&Keypair]) -> Result<u64, String> {
        let payer = self.payer.insecure_clone();
        self.send_paid(label, ixs, &payer, extra)
    }

    /// The transaction [`World::send_paid`] sends: v1, or legacy with a compute-unit limit before
    /// `ixs`.
    fn tx(&self, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair], blockhash: solana_message::Hash) -> Result<VersionedTransaction, String> {
        self.tx_asking(ixs, payer, extra, blockhash, soltx::CU_MAX)
    }

    /// [`World::tx`] asking `limit` compute units.
    fn tx_asking(
        &self,
        ixs: &[Instruction],
        payer: &Keypair,
        extra: &[&Keypair],
        blockhash: solana_message::Hash,
        limit: u32,
    ) -> Result<VersionedTransaction, String> {
        if self.v1 {
            let mut signers: Vec<&Keypair> = vec![payer];
            signers.extend_from_slice(extra);
            v1_tx_asking(ixs, &signers, blockhash, limit)
        } else {
            Ok(legacy_tx(&with_limit(ixs, limit), payer, extra, blockhash))
        }
    }

    /// Whether one transaction of [`World::send_paid`] carries `ixs`, `payer` paying and signing.
    fn fits(&self, ixs: &[Instruction], payer: &Keypair) -> bool {
        self.tx(ixs, payer, &[], solana_message::Hash::default())
            .is_ok_and(|tx| wincode::serialized_size(&tx).is_ok_and(|n| n as usize <= if self.v1 { V1_MAX } else { LEGACY_MAX }))
    }

    /// [`World::send`] with `payer` paying the fee.
    fn send_paid(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<u64, String> {
        self.send_asking(label, ixs, payer, extra, soltx::CU_MAX)
    }

    /// [`World::send_paid`] asking `limit` compute units, as a client that sizes its limit sends
    /// it: a program that needs more fails the transaction.
    fn send_asking(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair], limit: u32) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let tx = self.tx_asking(ixs, payer, extra, self.svm.latest_blockhash(), limit).map_err(|e| format!("{label}: {e}"))?;
        let bytes = wincode::serialize(&tx).unwrap().len();
        let most = if self.v1 { V1_MAX } else { LEGACY_MAX };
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

    /// [`World::send_asking`] at the limit `net::Chain::send` asks: the units a simulation under
    /// the most a transaction may ask used, and the margin (`soltx::cu_limit`).
    fn send_simulated(&mut self, label: &str, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<u64, String> {
        let probe = self.tx_asking(ixs, payer, extra, self.svm.latest_blockhash(), soltx::CU_MAX).map_err(|e| format!("{label}: {e}"))?;
        let used = self.svm.simulate_transaction(probe).map_err(|e| format!("{label}: simulated: {:?}", e.err))?.meta.compute_units_consumed;
        self.send_asking(label, ixs, payer, extra, soltx::cu_limit(used))
    }

    /// The same, as a v0 transaction whose non-signer accounts (other than the invoked programs)
    /// come from an address lookup table active from slot zero.
    fn send_v0(&mut self, label: &str, ixs: &[Instruction]) -> Result<u64, String> {
        use solana_address_lookup_table_interface::{
            program as alt_program,
            state::{AddressLookupTable, LookupTableMeta},
        };
        use solana_message::{v0, AddressLookupTableAccount, VersionedMessage};
        let all = with_cu_limit(ixs);
        let mut addresses: Vec<Address> = Vec::new();
        for ix in &all {
            for m in &ix.accounts {
                if !m.signer && !addresses.contains(&m.address) {
                    addresses.push(m.address);
                }
            }
        }
        let addresses: Vec<_> = addresses.iter().map(sdk).collect();
        let table = unique();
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
        let msg = v0::Message::try_compile(
            &sdk(&self.payer.pubkey()),
            &sdk_ixs(&all),
            &[AddressLookupTableAccount { key: sdk(&table), addresses }],
            self.svm.latest_blockhash(),
        )
        .unwrap();
        let tx = VersionedTransaction::try_new(VersionedMessage::V0(msg), &[&self.payer]).unwrap();
        let bytes = wincode::serialize(&tx).unwrap().len();
        assert!(bytes <= LEGACY_MAX, "{label}: {bytes} B exceeds 1,232 B");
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

    /// Warp the chain to `slot`.
    fn warp(&mut self, slot: u64) {
        self.svm.warp_to_slot(slot);
    }

    fn now(&self) -> (u64, i64) {
        let c: solana_clock::Clock = self.svm.get_sysvar();
        (c.slot, c.unix_timestamp)
    }

    /// The terms of a pool request (mode B) by the world's requester, its deadline `deadline_in`
    /// slots from now, its engines the clients' default (authenticated only); its template
    /// buffer holds [`template_bytes`] ([`World::create`]).
    fn pool_terms<'a>(&self, nonce: u64, query: &'a [u8], deadline_in: u64) -> pqtlsn_sol_wire::ix::CreateRequest<'a> {
        pqtlsn_sol_wire::ix::CreateRequest {
            nonce,
            prover_fee: PROVER_FEE,
            seat_fee: SEAT_FEE,
            deadline_slot: self.now().0 + deadline_in,
            mode: rq::MODE_POOL,
            shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
            prover_pay: rq::PAY_ON_ANSWER,
            check: 0,
            engines: pqtlsn_sol_wire::policy::Engines::default_for(pqtlsn_sol_wire::policy::Mode::Pool) as u8,
            answer: 0,
            recipient: [0; 32],
            n_requests: 1,
            max_response_records: 0,
            max_response_bytes: 0,
            provers: &[],
            spki_sha256: SPKI,
            server_name: SERVER_NAME,
            template: template(),
            url: b"https://api.example.com/v1/price?symbol=DREGG",
            query,
        }
    }

    /// Create a request with `terms`, signed by the world's requester, listing the world's seat.
    fn create(&mut self, terms: &pqtlsn_sol_wire::ix::CreateRequest) -> Result<Address, String> {
        let seat = self.seat;
        self.create_listing(terms, &[seat])
    }

    /// [`World::create`] listing `seats`.
    fn create_listing(&mut self, terms: &pqtlsn_sol_wire::ix::CreateRequest, seats: &[Address]) -> Result<Address, String> {
        self.create_with_template(terms, seats, &template_bytes())
    }

    /// [`World::create_listing`], a pool request's template buffer holding `tpl`: made, written
    /// whole and then taken by `CreateRequest` ([`Ix::template_upload`]), in as few transactions
    /// as fit, the world's payer paying and the requester signing.
    fn create_with_template(&mut self, terms: &pqtlsn_sol_wire::ix::CreateRequest, seats: &[Address], tpl: &[u8]) -> Result<Address, String> {
        let r = self.requester.insecure_clone();
        let req = self.ix.pdas.request(&r.pubkey(), terms.nonce);
        let create = self.ix.create_request(self.payer.pubkey(), r.pubkey(), self.requester_token, seats, terms);
        if terms.mode != rq::MODE_POOL {
            self.send("create_request", &[create], &[&r])?;
            return Ok(req);
        }
        let rent = self.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + tpl.len());
        let fits = |ixs: &[Instruction]| {
            self.tx(ixs, &self.payer, &[&r], solana_message::Hash::default())
                .is_ok_and(|tx| wincode::serialized_size(&tx).is_ok_and(|n| n as usize <= if self.v1 { V1_MAX } else { LEGACY_MAX }))
        };
        let plan = self.ix.template_upload(self.payer.pubkey(), r.pubkey(), req, tpl, rent, vec![], create, fits)?;
        let n = plan.len();
        for (i, tx) in plan.iter().enumerate() {
            if let Err(e) = self.send(if i + 1 == n { "create_request" } else { "write_template" }, tx, &[&r]) {
                // As the client does: an upload no request took is closed, its rent back.
                let t = self.ix.pdas.template(&r.pubkey(), &req);
                if self.svm.get_account(&t).is_some_and(|a| a.lamports > 0) {
                    self.send("close_template", &[self.ix.close_template(r.pubkey(), req)], &[&r]).expect("the maker closes its upload");
                }
                return Err(e);
            }
        }
        Ok(req)
    }

    /// A pool request: any prover may commit it.
    fn create_request(&mut self, nonce: u64, query: &Query) -> Address {
        self.create_request_with(nonce, query, DEADLINE_IN)
    }

    /// A pool request with its deadline `deadline_in` slots from now.
    fn create_request_with(&mut self, nonce: u64, query: &Query, deadline_in: u64) -> Address {
        let q = query.encode();
        self.create(&self.pool_terms(nonce, &q, deadline_in)).unwrap()
    }

    /// A request whose requester is its own prover (mode A): no prover fee, the template only by
    /// its digest, either engine.
    fn create_self(&mut self, nonce: u64, query: &Query) -> Result<Address, String> {
        let q = query.encode();
        let terms = pqtlsn_sol_wire::ix::CreateRequest {
            prover_fee: 0,
            mode: rq::MODE_SELF,
            shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
            engines: rq::ENGINES_ANY,
            n_requests: 1,
            max_response_records: 0,
            max_response_bytes: 0,
            ..self.pool_terms(nonce, &q, DEADLINE_IN)
        };
        self.create(&terms)
    }

    /// `s`'s commitment to `req` by `p` through the world's seat, of `statement`, `endorsement` and
    /// `records` (`s`'s own, or deviant ones), bonded from `p`'s token account when the request
    /// takes a bond.
    fn commitment<'a>(
        &self,
        req: Address,
        p: &Keypair,
        s: &canned::Session,
        statement: &'a [u8],
        endorsement: &'a [u8],
        records: &'a [u8],
    ) -> Commitment<'a> {
        let bond = (rq::bond(&self.data(&req)).unwrap_or(0) != 0).then(|| commit::Bond {
            prover_token: if p.pubkey() == self.prover.pubkey() { self.prover_token } else { self.requester_token },
            escrow: self.ix.pdas.escrow(&req),
            mint: DREGG_MINT_MAINNET,
        });
        Commitment {
            program: self.program,
            submitter: p.pubkey(),
            request: req,
            seat: self.seat,
            statement,
            endorsement,
            records,
            opening: pqtlsn_sol_seat::commit::Opening::Posted { pad: s.pad, salt: s.salt },
            bond,
        }
    }

    /// The statement context of a session for `req` committed by the world's prover through the
    /// world's seat.
    fn context(&self, req: Address) -> canned::Context {
        self.context_of(req, self.prover.pubkey())
    }

    /// [`World::context`] of a session `submitter` commits.
    fn context_of(&self, req: Address, submitter: Address) -> canned::Context {
        canned::Context {
            program_id: self.program,
            genesis: GENESIS,
            request_account: req,
            submitter,
            seat: self.seat,
            server_id: self.server_id,
            template: template(),
            time_unix: self.now().1 as u64,
        }
    }

    /// What the world's seat signs for `s` and `req` now: this instance and attempt of the
    /// request, and a commit-by slot one commit window for its records ahead, at most the
    /// deadline (as a seat signs it).
    fn endorsement(&self, req: Address, s: &canned::Session) -> Endorsement {
        let d = self.data(&req);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        let commit_by = (self.now().0 + pqtlsn_sol_seat::chain::commit_window(s.buffer().len())).min(at(rq::DEADLINE_SLOT));
        let attempt = u32::from_le_bytes(d[rq::ATTEMPT..rq::ATTEMPT + 4].try_into().unwrap());
        s.endorsement(self.program, req, at(rq::CREATED_SLOT), attempt, self.seat, commit_by)
    }

    /// The world's seat's endorsement of `s` for `req` (its lock, its commit-by slot and its Jorts
    /// signature on leaf `leaf`), as the buffer carries it.
    fn endorse(&self, req: Address, s: &canned::Session, key: &JortsKey, leaf: u32) -> [u8; ENDORSEMENT_LEN] {
        let e = self.endorsement(req, s);
        let sig = key.sign(leaf, &e.digest(&Keccak256), &[leaf as u8; 20]).unwrap();
        e.in_buffer(&sig).unwrap()
    }

    /// A leaf of the world's seat no endorsement here has taken.
    fn leaf(&mut self) -> u32 {
        self.leaves += 1;
        self.leaves
    }

    fn commit(&mut self, req: Address, s: &canned::Session) -> Result<u64, String> {
        let p = self.prover.insecure_clone();
        self.commit_by(req, s, &p)
    }

    /// The whole commitment of `s` by `p`, the seat having endorsed it on a fresh leaf: the
    /// buffer, its writes and the one `Commit` ([`commit::upload`]). The compute units of the
    /// transaction carrying `Commit`.
    fn commit_by(&mut self, req: Address, s: &canned::Session, p: &Keypair) -> Result<u64, String> {
        let leaf = self.leaf();
        self.commit_signed(req, s, p, seat_key(), leaf)
    }

    /// [`World::commit_by`] with the endorsement signed by `key` on `leaf`.
    fn commit_signed(&mut self, req: Address, s: &canned::Session, p: &Keypair, key: &JortsKey, leaf: u32) -> Result<u64, String> {
        let endorsement = self.endorse(req, s, key, leaf);
        let (statement, buf) = (s.statement_bytes(), s.buffer());
        let c = self.commitment(req, p, s, &statement, &endorsement, &buf);
        self.upload(&c, p)
    }

    /// Send what [`commit::upload`] plans for `c` as `p`, stage by stage, closing first an upload
    /// of `p`'s for the request that no `Commit` took, each transaction asking the units
    /// [`commit::upload_limit`] gives it (as `TxCommitter` does); the compute units of the
    /// transaction carrying `Commit`.
    fn upload(&mut self, c: &Commitment, p: &Keypair) -> Result<u64, String> {
        if self.svm.get_account(&commit::buffer(&c.program, &c.submitter, &c.request)).is_some_and(|a| raw(&a.owner) == self.program)
            && self.data(&c.request).get(rq::STATE) == Some(&rq::OPEN)
        {
            let close = [c.close_buffer()];
            self.send_asking("close_buffer", &close, p, &[], commit::upload_limit(&self.program, &close))?;
        }
        let rent = self.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + c.endorsement.len() + c.records.len());
        let mut cu = 0;
        for stage in commit::upload(c, true, rent, |ixs| self.fits(ixs, p)) {
            for ixs in stage {
                let label = if ixs.iter().any(|i| i.program == self.program && i.data.first() == Some(&ix::COMMIT)) { "commit" } else { "write" };
                let used = self.send_asking(label, &ixs, p, &[], commit::upload_limit(&self.program, &ixs))?;
                if label == "commit" {
                    cu = used;
                }
            }
        }
        Ok(cu)
    }

    /// `c`'s buffer made and its whole body (the endorsement, then the records) written as `p`,
    /// as many writes as transactions carry, without the `Commit`.
    fn stage(&mut self, c: &Commitment, p: &Keypair) -> Result<(), String> {
        let rent = self.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + c.endorsement.len() + c.records.len());
        self.send_paid("create_buffer", &c.create_buffer(rent), p, &[])?;
        self.write_body(c, p)
    }

    /// `c`'s whole body written into its buffer as `p` ([`World::body_writes`]).
    fn write_body(&mut self, c: &Commitment, p: &Keypair) -> Result<(), String> {
        let body = c.body();
        for (at, n) in self.body_writes(c, p) {
            self.send_paid("write", &[c.write(at, &body[at as usize..at as usize + n])], p, &[])?;
        }
        Ok(())
    }

    /// The writes of `c`'s body (the endorsement, then the records), `(offset, length)`, each as
    /// long as one transaction of `p`'s carries.
    fn body_writes(&self, c: &Commitment, p: &Keypair) -> Vec<(u32, usize)> {
        let body = c.body();
        let (mut out, mut at) = (Vec::new(), 0);
        while at < body.len() {
            let (mut lo, mut hi) = (1, body.len() - at);
            while lo < hi {
                let mid = (lo + hi).div_ceil(2);
                if self.fits(&[c.write(at as u32, &body[at..at + mid])], p) {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            out.push((at as u32, lo));
            at += lo;
        }
        out
    }

    /// The buffer `req` recorded at `Commit`.
    fn buffer_of(&self, req: Address) -> Address {
        self.data(&req)[rq::BUFFER..rq::BUFFER + 32].try_into().unwrap()
    }

    /// The serving seat releases its masked secret of `s` with the token its endorsement locked.
    fn release(&mut self, req: Address, s: &canned::Session) -> Result<u64, String> {
        let seat = self.seat;
        self.release_to(req, seat, &s.masked(), &s.token)
    }

    /// A release of `masked` with `token`, posted for `seat`.
    fn release_to(&mut self, req: Address, seat: Address, masked: &[u8; 32], token: &[u8; 32]) -> Result<u64, String> {
        let ix = self.ix.release(self.payer.pubkey(), req, seat, masked, token);
        self.send("release", &[ix], &[])
    }

    /// Anyone (the world's payer) opens `req` from its committed buffer to its conclusion; how
    /// many transactions.
    fn open(&mut self, req: Address) -> Result<usize, String> {
        let mut n = 0;
        while self.state(&req) == rq::RELEASED {
            let ix = self.ix.open(
                self.payer.pubkey(),
                req,
                &self.data(&req),
                self.buffer_of(req),
                pqtlsn_sol_client::open_budget(self.data(&req)[rq::SUITE], usize::from(self.data(&req)[rq::N_QUERIES])),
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

    /// The slot after which no release lands for `req`.
    fn release_end(&self, req: &Address) -> u64 {
        let d = self.data(req);
        let at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        rq::release_end(at(rq::COMMIT_BY))
    }

    /// Settle `req` once its release window is over and its deadline has come (an unreleased
    /// committed request expires then; between the two it reopens instead).
    fn settle_late(&mut self, req: Address) -> Result<u64, String> {
        let d = self.data(&req);
        let deadline = u64::from_le_bytes(d[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
        let at = (self.release_end(&req) + 1).max(deadline);
        if self.now().0 < at {
            self.svm.warp_to_slot(at);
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
/// `SATS_(n+1)` from `SATS_n` (RFC 8446 section 7.2).
fn next_secret(s: &[u8; 32]) -> [u8; 32] {
    pqtlsn_crypto::kdf::hkdf_expand_label(pqtlsn_crypto::kdf::HashAlg::Sha256, s, "traffic upd", &[], 32).try_into().unwrap()
}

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
    w.release(req, &s).unwrap();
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
        assert_eq!(a.mode, rq::MODE_POOL, "a pool request, proved by the prover that committed it");
        assert_eq!(a.date_unix, 1_796_799_600);
        let (n, cu, _) = w.meter.total("open");
        let (n_w, cu_w, b_w) = w.meter.total("write");
        let (_, cu_rel, b_rel) = w.meter.total("release");
        let (_, cu_c, b_c) = w.meter.total("commit");
        report.push(format!(
            "response {:>6} B (body {:>5}, {} records): write {} tx {} CU (max {} B/tx) | commit {} CU {} B | release {} CU ({} B) | open {} tx {} CU, {:.1} CU/B",
            resp.len(), body.len(), spec_records(&spec), n_w, cu_w, b_w, cu_c, b_c, cu_rel, b_rel, n, cu, cu as f64 / resp.len() as f64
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
        // The request's, its escrow's and its template buffer's, all paid by the payer.
        let rent = w.lamports(&req) + w.lamports(&escrow) + w.lamports(&w.ix.pdas.template(&r.pubkey(), &req));
        // The buffer's rent back to the prover first (design D11), then the request.
        let buffer_rent = w.lamports(&w.buffer_of(req));
        let before_prover = w.lamports(&w.prover.pubkey());
        w.send("close_buffer", &[w.ix.close_buffer_to(req, w.buffer_of(req), w.prover.pubkey())], &[]).unwrap();
        assert_eq!(w.lamports(&w.prover.pubkey()), before_prover + buffer_rent, "the buffer's rent to the prover");
        let (before_payer, before_requester) = (w.lamports(&w.payer.pubkey()), w.lamports(&r.pubkey()));
        w.send("close", &[w.ix.close_request(r.pubkey(), req, &w.data(&req), w.requester_token, w.payer.pubkey()).unwrap()], &[&r]).unwrap();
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
/// transactions. Per response: the writes that upload it with the seat's endorsement (in any order:
/// they could go in parallel), the one `Commit`, the opens (anyone, after the secret is out), and
/// the rent the prover fronts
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
            let (_, cu_c, b_c) = w.meter.total("commit");
            let max_o = w.meter.rows.iter().filter(|r| r.0.starts_with("open")).map(|r| r.1).max().unwrap_or(0);
            report.push(format!(
                "{} response {:>6} B (buffer {buf_len} B, rent {rent} lamports): write {n_w} tx {cu_w} CU (max {b_w} B/tx) | commit {cu_c} CU {b_c} B | open {n_o} tx {cu_o} CU (max {max_o} CU/tx) | {} tx before the release",
                if v1 { "v1    " } else { "legacy" },
                resp.len(),
                n_w + 1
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
/// header section, inside the queried key, inside the number token, and one byte per record (a
/// response short enough that its one-byte records stay within the largest record limit a request
/// declares, `rq::LARGEST_RECORDS`, which the world's requests take); in legacy transactions and in
/// v1 ones, which carry several records each.
#[test]
fn a_response_split_anywhere_across_records_fulfils() {
    let resp = http(&body_of(100));
    assert!(resp.len() <= usize::from(rq::LARGEST_RECORDS), "one byte per record is within the record limit: {} B", resp.len());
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
    w.release(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    (req, s)
}

/// Design row 10 (D11), as one instruction: the upload is the commitment. A buffer is only its
/// maker's upload until `Commit` takes it whole: only the submitter writes, nothing past its end; a
/// buffer whose second record header is `17 03 01` is refused at `Commit` and nothing is committed;
/// the same buffer written right is taken, `Commit` fixes `R = Keccak-256(records)`, and nothing is
/// written or committed after it; no release lands before the commitment; nothing opens before the
/// secret is out; then a third party opens it, and once the request settled the buffer's rent goes
/// back to the prover, before which the request does not close.
#[test]
fn the_upload_is_the_commitment_taken_once_whole_and_opened_by_anyone() {
    let mut w = World::new();
    let mut spec = canned::Spec::new(&http(&body_of(400)));
    spec.record_size = 200;
    let req = w.create_request(2, &price_query());
    let sats = [0x52; 32];
    let s = canned::session(&w.context(req), sats, [2; 32], canned::records(&spec, &sats));
    assert!(s.records.len() >= 2);
    let p = w.prover.insecure_clone();
    let leaf = w.leaf();
    let endorsement = w.endorse(req, &s, seat_key(), leaf);
    let (statement, buf) = (s.statement_bytes(), s.buffer());
    let c = w.commitment(req, &p, &s, &statement, &endorsement, &buf);
    let mut bad = buf.clone();
    bad[s.records[0].len() + 2] = 0x01;
    let c_bad = Commitment { records: &bad, ..c };
    w.stage(&c_bad, &p).unwrap();
    assert!(w.release(req, &s).is_err(), "a release before any commitment");
    let e = w.send("commit", &[c_bad.commit()], &[&p]).unwrap_err();
    assert!(e.contains("Custom(25)"), "a second record header 17 03 01: {e}");
    assert_eq!(w.state(&req), rq::OPEN, "nothing committed");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let by_stranger = Commitment { submitter: stranger.pubkey(), ..c };
    assert!(w.send("write", &[by_stranger.write(0, &buf[..10])], &[&stranger]).is_err(), "not the submitter");
    let end = (endorsement.len() + buf.len()) as u32;
    assert!(w.send("write", &[c.write(end - 4, &buf[..10])], &[&p]).is_err(), "past the buffer's end");
    w.write_body(&c, &p).unwrap();
    w.send("commit", &[c.commit()], &[&p]).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    let d = w.data(&req);
    assert_eq!(d[rq::RESP_COMMIT..rq::RESP_COMMIT + 32], pqtlsn_wire::records::buffer_commitment(&Keccak256, &[&buf]), "R is the records' Keccak");
    assert_eq!(u32::from_le_bytes(d[rq::N_RECORDS..rq::N_RECORDS + 4].try_into().unwrap()) as usize, s.records.len());
    assert!(w.send("write", &[c.write(ix::WRITE_RECORDS, &bad[..10])], &[&p]).is_err(), "a write after the commitment");
    let e = w.send("commit again", &[c.commit()], &[&p]).unwrap_err();
    assert!(e.contains("Custom(1)"), "committed once: {e}");
    assert!(
        w.send("open", &[w.ix.open(w.payer.pubkey(), req, &w.data(&req), w.buffer_of(req), OPEN_BUDGET)], &[]).is_err(),
        "nothing opens before the secret"
    );
    w.release(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // A stranger opens it, paying its own transactions, a little at a time.
    let mut opens = 0;
    while w.state(&req) == rq::RELEASED {
        w.send("open", &[w.ix.open(stranger.pubkey(), req, &w.data(&req), w.buffer_of(req), 64)], &[&stranger]).unwrap();
        opens += 1;
    }
    assert!(opens > 2);
    assert_eq!(w.state(&req), rq::FULFILLED);
    assert!(w.send("open", &[w.ix.open(stranger.pubkey(), req, &w.data(&req), w.buffer_of(req), OPEN_BUDGET)], &[&stranger]).is_err(), "concluded");
    // The buffer's rent to the prover once the request settled; the request closes after it.
    let buffer = w.buffer_of(req);
    let rent = w.lamports(&buffer);
    assert!(rent > 0);
    assert!(w.send("close_buffer", &[w.ix.close_buffer(req, p.pubkey())], &[&p]).is_err(), "before settlement");
    let (bp, bs) = (w.balance(&w.prover_token), w.balance(&w.opener_token));
    w.settle_late(req).unwrap();
    assert_eq!(w.balance(&w.prover_token) - bp, PROVER_FEE, "the fee is the prover's");
    assert_eq!(w.balance(&w.opener_token), bs, "the stranger's transactions earn nothing");
    let r = w.requester.insecure_clone();
    let close = |w: &mut World| {
        w.send("close_request", &[w.ix.close_request(r.pubkey(), req, &w.data(&req), w.requester_token, w.payer.pubkey()).unwrap()], &[&r])
    };
    assert!(close(&mut w).is_err(), "the buffer first");
    assert!(w.send("close_buffer", &[w.ix.close_buffer_to(req, buffer, stranger.pubkey())], &[]).is_err(), "the rent is the submitter's");
    let before = w.lamports(&p.pubkey());
    w.send("close_buffer", &[w.ix.close_buffer_to(req, buffer, p.pubkey())], &[]).unwrap();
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
        w.release(req, &s).unwrap();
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
            let q = small.encode();
            let req = w.create(&pqtlsn_sol_wire::ix::CreateRequest { prover_pay: pay, ..w.pool_terms(nonce, &q, DEADLINE_IN) }).unwrap();
            assert_eq!(w.data(&req)[rq::PROVER_PAY], pay);
            let sats = [0x46 ^ i as u8; 32];
            let s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(&resp), &sats));
            w.commit(req, &s).unwrap();
            w.release(req, &s).unwrap();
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
    let q = price_query().encode();
    let req = w.create(&pqtlsn_sol_wire::ix::CreateRequest { prover_pay: rq::PAY_ON_MATCH, ..w.pool_terms(70, &q, DEADLINE_IN) }).unwrap();
    let sats = [0x47; 32];
    let s = canned::session(&w.context(req), sats, [70; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":2}}")), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s).unwrap();
    w.open(req).unwrap();
    assert_eq!(pqtlsn_sol_wire::account::answer(&w.data(&req)).unwrap().prover_pay, rq::PAY_ON_MATCH);
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle(req).unwrap();
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (PROVER_FEE, 0));
    // An unknown choice is refused, and a self-proving request has no prover to pay.
    let e = w.create(&pqtlsn_sol_wire::ix::CreateRequest { prover_pay: 2, ..w.pool_terms(71, &q, DEADLINE_IN) }).unwrap_err();
    assert!(e.contains("Custom(26)"), "{e}");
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
    assert_eq!(w.balance(&escrow), ESCROWED, "and nothing more while open");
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
    let (statement, buf) = (s.statement_bytes(), s.buffer());
    let endorsement = [0u8; ENDORSEMENT_LEN];
    let c = w.commitment(req, &w.prover, &s, &statement, &endorsement, &buf);
    let ixs = [
        c.commit(),
        c.write(0, &[0; 8]),
        w.ix.open(w.payer.pubkey(), req, &w.data(&req), w.ix.pdas.buffer(&w.prover.pubkey(), &req), 64),
        w.ix.close_buffer(req, w.prover.pubkey()),
        w.ix.settle(req, w.seat, w.prover_token, w.requester_token, w.seat_token),
        w.ix.release(w.payer.pubkey(), req, w.seat, &[0; 32], &[0; 32]),
        w.ix.create_request(w.payer.pubkey(), w.requester.pubkey(), w.requester_token, &[w.seat], &w.pool_terms(15, &[], 1)),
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
        // The seat's attestation record, a PDA of the seat (`Commit` reads it).
        commit::attestation_address(&w.program, &w.seat),
        w.ix.pdas.buffer(&w.prover.pubkey(), &req),
        DREGG_MINT_MAINNET,
        TOKEN_2022,
        pqtlsn_sol_client::SYSTEM,
        // The builders' account, which the build fixes (`CreateRequest` and `Settle` take only it).
        w.builder_token,
        // The template buffer the requester made for the request.
        w.ix.pdas.template(&w.requester.pubkey(), &w.ix.pdas.request(&w.requester.pubkey(), 15)),
    ];
    for ix in &ixs {
        for m in &ix.accounts {
            assert!(known.contains(&m.address), "an account no party names: {}", base58(&m.address));
        }
    }
    w.commit(req, &s).unwrap();
    w.release(req, &s).unwrap();
    w.open(req).unwrap();
    let (bp, br) = (w.balance(&w.prover_token), w.balance(&w.requester_token));
    w.settle(req).unwrap();
    assert_eq!((w.balance(&w.prover_token) - bp, w.balance(&w.requester_token) - br), (PROVER_FEE, 0));
    assert_eq!(w.earned(), SEAT_FEE);
}

/// The statement's context is the program's hash of its own id, the seat's genesis, the request's
/// address and its submitter (`pqtlsn_sol_wire::context::context`): a session that signed a context
/// naming any other is refused at `Commit` (`STATEMENT`), and so is a statement of any kind but a
/// deferred one: a relayed statement (kind 1) and a resumed one (kind 3, whose length is not the
/// one `Commit` carries) never commit.
#[test]
fn commit_refuses_another_context_and_other_kinds() {
    let mut w = World::new();
    let req = w.create_request(16, &price_query());
    let sats = [0x48; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats);
    let ctx = w.context(req);
    let good = canned::session(&ctx, sats, [16; 32], records.clone());
    let refused = |w: &mut World, s: &canned::Session, what: &str| {
        let e = w.commit(req, s).unwrap_err();
        assert!(e.contains("Custom(3)"), "{what}: {e}");
        assert_eq!(w.state(&req), rq::OPEN, "{what}: nothing committed");
    };
    for (what, c) in [
        ("another program", canned::Context { program_id: [1; 32], ..ctx }),
        ("another genesis", canned::Context { genesis: [1; 32], ..ctx }),
        ("another request", canned::Context { request_account: w.ix.pdas.request(&w.requester.pubkey(), 17), ..ctx }),
        ("another submitter", canned::Context { submitter: w.requester.pubkey(), ..ctx }),
        ("another seat", canned::Context { seat: [2; 32], ..ctx }),
    ] {
        refused(&mut w, &canned::session(&c, sats, [16; 32], records.clone()), what);
    }
    // Kind 1: the same session, released relayed (its last field the response commitment).
    let mut relayed = good.clone();
    relayed.statement.release = Release::Relayed { resp_commit: good.resp_commit };
    assert_eq!(relayed.statement_bytes()[17], 1);
    refused(&mut w, &relayed, "a relayed statement (kind 1)");
    // Kind 3: a resumed statement over this request's context, server and template.
    let resumed = Statement::Resumed(Resumed { core: good.statement.core, position: NotaryPosition::OffPath, resp_commit: good.resp_commit });
    let p = w.prover.insecure_clone();
    let leaf = w.leaf();
    let endorsement = w.endorse(req, &good, seat_key(), leaf);
    let (resumed, buf) = (resumed.to_bytes(), good.buffer());
    assert_ne!(resumed.len(), good.statement_bytes().len());
    let e = w.upload(&w.commitment(req, &p, &good, &resumed, &endorsement, &buf), &p).unwrap_err();
    assert!(e.contains("InvalidInstructionData"), "a resumed statement (kind 3), not the length of a kind 2: {e}");
    assert_eq!(w.state(&req), rq::OPEN);
    // The statement of this request's own context commits.
    w.commit(req, &good).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    assert_eq!(w.data(&req)[rq::STATEMENT_DIGEST..rq::STATEMENT_DIGEST + 32], Keccak256.hash(&good.statement_bytes()), "the digest of the bytes");
}

#[test]
fn commit_refusals() {
    let mut w = World::new();
    let req = w.create_request(6, &price_query());
    let sats = [0x47; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats);
    let good = canned::session(&w.context(req), sats, [6; 32], records.clone());
    let try_with = |w: &mut World, f: &dyn Fn(&mut Shared)| {
        let mut s = good.clone();
        f(&mut s.statement);
        w.commit(req, &s)
    };
    assert!(try_with(&mut w, &|s| s.core.server_id = [1; 32]).is_err(), "another server");
    assert!(try_with(&mut w, &|s| s.core.template = [1; 32]).is_err(), "another template");
    assert!(try_with(&mut w, &|s| s.engine = 5).is_err(), "resumption is a kind, not an engine byte");
    assert!(try_with(&mut w, &|s| s.engine = 3).is_err(), "a retired engine byte");
    assert!(try_with(&mut w, &|s| s.binding = 1).is_err(), "seat-bound request");
    assert!(try_with(&mut w, &|s| s.split = 1).is_err(), "key-update split");
    assert!(try_with(&mut w, &|s| s.core.suite = 0x1301).is_err(), "AES suite");
    // A statement older than the cluster's clock by more than the statement skew (the seat's own
    // skew and the longest commit window, `rq::STATEMENT_SKEW`): STALE.
    let e = try_with(&mut w, &|s| s.core.time_unix -= rq::STATEMENT_SKEW + 1).unwrap_err();
    assert!(e.contains("Custom(14)"), "stale statement: {e}");
    // One seat on the chain path: a statement of a quorum is refused.
    assert!(
        try_with(&mut w, &|s| {
            s.seats = 3;
            s.threshold = 2;
        })
        .is_err(),
        "2 of 3"
    );
    // Another key's commitment of a session whose context names the prover: refused, whatever it
    // uploaded.
    let other = Keypair::new();
    w.svm.airdrop(&other.pubkey(), 1_000_000_000).unwrap();
    let leaf = w.leaf();
    let endorsement = w.endorse(req, &good, seat_key(), leaf);
    let (statement, buf) = (good.statement_bytes(), good.buffer());
    let theirs = w.commitment(req, &other, &good, &statement, &endorsement, &buf);
    assert!(w.upload(&theirs, &other).is_err(), "a session bound to another submitter");
    assert_eq!(w.state(&req), rq::OPEN);
    // sol-review-3 H1: the pad and salt must open the statement's pad commitment; nothing is
    // committed otherwise.
    let p = w.prover.insecure_clone();
    let c = w.commitment(req, &p, &good, &statement, &endorsement, &buf);
    for (what, pad, salt) in [("another pad", [1; 32], good.salt), ("another salt", good.pad, [2; 32])] {
        let e = w.upload(&Commitment { opening: pqtlsn_sol_seat::commit::Opening::Posted { pad, salt }, ..c }, &p).unwrap_err();
        assert!(e.contains("Custom(21)"), "{what}: {e}");
        assert_eq!(w.state(&req), rq::OPEN, "{what}: nothing committed");
    }
    w.upload(&c, &p).unwrap();
    assert_eq!(w.data(&req)[rq::PAD..rq::PAD + 32], good.pad, "the pad, with the commitment");
    assert!(w.commit(req, &good).is_err(), "a second commitment under the authenticated engine is a reroll");
    // The release: a masked secret that, xor the posted pad, is not the committed secret lands
    // nothing; a token that does not open the endorsement's lock lands nothing; the seat's true
    // release lands once.
    let mut wrong = good.masked();
    wrong[3] ^= 0x40;
    let seat = w.seat;
    let e = w.release_to(req, seat, &wrong, &good.token).unwrap_err();
    assert!(e.contains("Custom(9)"), "not the committed secret: {e}");
    let e = w.release_to(req, seat, &good.masked(), &[0x0b; 32]).unwrap_err();
    assert!(e.contains("Custom(34)"), "a token the lock does not open: {e}");
    assert_eq!(w.state(&req), rq::COMMITTED);
    w.release(req, &good).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    assert!(w.release(req, &good).is_err(), "one release");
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
    // Under the asymmetric engine, so a self-proving request: the requester commits.
    let r = w.requester.insecure_clone();
    let session = |w: &World, req: Address, records: Vec<Vec<u8>>| {
        let mut s = canned::session(&w.context_of(req, w.requester.pubkey()), sats, [8; 32], records);
        s.statement.engine = ENGINE_ASYMMETRIC;
        s
    };
    let req = w.create_self(80, &price_query()).unwrap();
    // What the seat holds: SATS_0 xor pad.
    let held = session(&w, req, honest.clone()).masked();
    assert_ne!(held, sats);
    let injected = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &held);
    let s = session(&w, req, injected);
    w.commit_by(req, &s, &r).unwrap();
    w.release(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED, "the program recovers SATS_0 from the release and the posted pad");
    assert!(w.open(req).is_err() || w.state(&req) != rq::FULFILLED, "injected records do not fulfil");
    assert_ne!(w.state(&req), rq::FULFILLED);
    // The control: the server's records, sealed under SATS_0.
    let req = w.create_self(81, &price_query()).unwrap();
    let s = session(&w, req, honest);
    w.commit_by(req, &s, &r).unwrap();
    w.release(req, &s).unwrap();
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
    assert!(w.release(req, &s).is_err(), "released: a second release is refused");
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    assert!(w.release(req, &s).is_err(), "concluded");
    w.settle(req).unwrap();
    assert_eq!(w.earned(), SEAT_FEE);
    // Committed and never released: past the window nothing is taken.
    let req = w.create_request(35, &price_query());
    let sats = [0x35; 32];
    let s = canned::session(&w.context(req), sats, [35; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    w.warp(w.release_end(&req) + 1);
    assert!(w.release(req, &s).is_err(), "past the release window");
}

/// sol-review-3 M1 and round 2's fix 8: a commitment just before the deadline (where the seat's
/// commit-by slot is the deadline) leaves the seat the whole release window after its commit-by
/// slot (a seat may release only on the finalized commitment); the seat is silent only after it.
#[test]
fn a_commitment_at_the_deadline_leaves_the_seats_their_release_window() {
    let mut w = World::new();
    let req = w.create_request_with(32, &price_query(), 400);
    let sats = [0x32; 32];
    let s = canned::session(&w.context(req), sats, [32; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.warp(deadline - 5);
    w.commit(req, &s).unwrap();
    assert_eq!(w.release_end(&req), deadline + rq::RELEASE_WINDOW_SLOTS, "the window runs from the commit-by slot, the deadline here");
    w.warp(deadline + 1);
    assert!(w.settle(req).is_err(), "the seat's release window is still open");
    w.warp(w.release_end(&req));
    w.release(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // Released after the deadline: anyone opens it whenever.
    w.warp(deadline + 1_000);
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    // The control: past the window a release is refused and the request expires, the seat silent.
    let req2 = w.create_request_with(33, &price_query(), 400);
    let s2 = canned::session(&w.context(req2), sats, [33; 32], s.records.clone());
    let deadline2 = u64::from_le_bytes(w.data(&req2)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.warp(deadline2 - 5);
    w.commit(req2, &s2).unwrap();
    w.warp(w.release_end(&req2) + 1);
    assert!(w.release(req2, &s2).is_err(), "past the release window");
    w.settle(req2).unwrap();
    assert_eq!(w.data(&req2)[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_SEAT_SILENT.to_le_bytes());
}

/// P6, refused: the seat's endorsement names what it endorsed. An endorsement signed over another
/// statement, another request or instance of it, another seat, another program, other records, or
/// another release lock or commit-by slot than the buffer carries is refused at `Commit`
/// (`SIGNATURE`), and nothing is committed; the seat's own commits.
#[test]
fn an_endorsement_signed_for_another_commitment_is_refused() {
    let mut w = World::new();
    let req = w.create_request(12, &price_query());
    let sats = [0x12; 32];
    let s = canned::session(&w.context(req), sats, [12; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":1}}")), &sats));
    let good = w.endorsement(req, &s);
    let p = w.prover.insecure_clone();
    let (statement, buf) = (s.statement_bytes(), s.buffer());
    for (what, signed) in [
        ("another statement", Endorsement { statement_digest: [1; 32], ..good }),
        ("another request", Endorsement { request: [1; 32], ..good }),
        ("another seat", Endorsement { seat: [1; 32], ..good }),
        ("another program", Endorsement { program_id: [1; 32], ..good }),
        ("another lock than the buffer's", Endorsement { lock: [1; 32], ..good }),
        ("another instance of the request", Endorsement { instance: good.instance + 1, ..good }),
        ("other records", Endorsement { resp_commit: [1; 32], ..good }),
        ("another commit-by slot than the buffer's", Endorsement { commit_by: good.commit_by - 1, ..good }),
    ] {
        let leaf = w.leaf();
        let sig = seat_key().sign(leaf, &signed.digest(&Keccak256), &[1; 20]).unwrap();
        let endorsement = good.in_buffer(&sig).unwrap();
        let e = w.upload(&w.commitment(req, &p, &s, &statement, &endorsement, &buf), &p).unwrap_err();
        assert!(e.contains("Custom(5)"), "{what}: {e}");
        assert_eq!(w.state(&req), rq::OPEN, "{what}: nothing committed");
    }
    w.commit(req, &s).unwrap();
    w.release(req, &s).unwrap();
}

/// Design D5 and round 3's engine axis: the asymmetric engine on a request that allows any engine
/// (a self-proving one; no engine floor; it forges nothing), refused at `Commit` (`ENGINE`) on one
/// that allows only the authenticated engine, as every pool request does.
#[test]
fn the_asymmetric_engine_is_accepted_and_forges_nothing() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":2}}"));
    let sats = [0x49; 32];
    let session = |w: &World, req: Address, submitter: Address| {
        let mut s = canned::session(&w.context_of(req, submitter), sats, [7; 32], canned::records(&spec, &sats));
        s.statement.engine = ENGINE_ASYMMETRIC;
        s
    };
    let q = price_query().encode();
    let only = w.create(&w.pool_terms(8, &q, DEADLINE_IN)).unwrap();
    let e = w.commit(only, &session(&w, only, w.prover.pubkey())).unwrap_err();
    assert!(e.contains("Custom(37)"), "an asymmetric statement on an authenticated-only request: {e}");
    assert_eq!(w.state(&only), rq::OPEN);
    // Attested by the one notary, opened and fulfilled: a self-proving request, its requester
    // committing.
    let r = w.requester.insecure_clone();
    let req = w.create_self(7, &price_query()).unwrap();
    let s = session(&w, req, r.pubkey());
    w.commit_by(req, &s, &r).unwrap();
    // sol-review F1: once the notary has signed and released, the prover holds the keys and could
    // encrypt records of its own; a second commitment of them under the same statement (which the
    // signature covers, and which names no response) is refused, as is the same one again.
    let forged = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":999}}")), &sats);
    let mut s2 = s.clone();
    s2.resp_commit = pqtlsn_wire::records::buffer_commitment(&Keccak256, &forged.iter().map(Vec::as_slice).collect::<Vec<_>>());
    s2.records = forged;
    assert!(w.commit_by(req, &s2, &r).is_err(), "a second commitment with records the prover made");
    assert!(w.commit_by(req, &s, &r).is_err(), "any second commitment");
    w.release(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // The sealed records open and fulfil.
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// Design D9: no stake and no slashing. A leaf is safe because the seat's journal never signs
/// twice with it and the seat's bitmap refuses a second endorsement under it; the instructions that
/// staked, slashed and logged rotated-out keys (tags 5, 14, 15, 18, 20, 22) are refused as unknown.
#[test]
fn a_reused_leaf_is_refused_and_stake_and_slashing_are_gone() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":3}}"));
    let (_, _s1) = up_to_release(&mut w, 8, &spec);
    // The seat's endorsement of request 8 took a leaf; an endorsement of request 9 on the same
    // leaf is refused on-chain, and nothing is committed.
    let spent = w.leaves;
    let req2 = w.create_request(9, &price_query());
    let sats = [0x50; 32];
    let s2 = canned::session(&w.context(req2), sats, [9; 32], canned::records(&spec, &sats));
    let p = w.prover.insecure_clone();
    let e = w.commit_signed(req2, &s2, &p, seat_key(), spent).unwrap_err();
    assert!(e.contains("Custom(6)"), "leaf reuse: {e}");
    assert_eq!(w.state(&req2), rq::OPEN);
    w.commit(req2, &s2).unwrap();
    w.release(req2, &s2).unwrap();
    // The retired tags, with the accounts and data they took, are unknown instructions now.
    let p = w.payer.pubkey();
    let tok = token_acct(&mut w.svm, &p, 1_000_000);
    let accounts = vec![
        AccountMeta::writable_signer(p),
        AccountMeta::writable(w.seat),
        AccountMeta::writable(tok),
        AccountMeta::readonly(DREGG_MINT_MAINNET),
        AccountMeta::readonly(TOKEN_2022),
    ];
    // Stake and slashing (5, 14, 15, 18, 20, 22); seat sets and what only they had: their creation
    // (3, 27), a release, rotation and expiry naming a seat index (9, 4, 17), the reconstruction
    // from t shares (10), the vault's withdrawal (16), closing a set (19), a fact release naming a
    // seat index (29); facts (their post 28, their release 36).
    for tag in [3u8, 4, 5, 9, 10, 14, 15, 16, 17, 18, 19, 20, 22, 27, 28, 29, 36] {
        let mut data = vec![tag, 0];
        data.extend(1_000u64.to_le_bytes());
        let ix = Instruction { program: w.program, accounts: accounts.clone(), data };
        let e = w.send("retired", &[ix], &[]).unwrap_err();
        assert!(e.contains("InvalidInstructionData"), "tag {tag}: {e}");
    }
    assert_eq!(w.balance(&tok), 1_000_000, "nothing moved");
}

#[test]
fn rotation_replaces_a_seats_root_and_logs_it() {
    let mut w = World::new();
    let new = JortsKey::generate([0x77; 32], [0x78; 20], 10);
    let new_pk = new.public_key();
    let exp = SEAT_EXPIRY + 5;
    let d = pqtlsn_sol_wire::ix::Rotation {
        program_id: w.program,
        seat: w.seat,
        epoch: 0,
        new_pk_seed: new_pk[..20].try_into().unwrap(),
        new_pk_root: new_pk[20..].try_into().unwrap(),
        new_expiry: exp,
    }
    .digest(&Keccak256);
    // sol-review F8c: a leaf that signed an endorsement cannot sign the rotation as well.
    let req = w.create_request(79, &price_query());
    let sats = [0x79; 32];
    let s = canned::session(&w.context(req), sats, [79; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s).unwrap();
    let reused = seat_key().sign(w.leaves, &d, &[1; 20]).unwrap();
    assert!(
        w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp, &reused)], &[]).is_err(),
        "a leaf spent on an endorsement"
    );
    let bad = other_key().sign(5, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp, &bad)], &[]).is_err(), "signed by another key");
    let sig = seat_key().sign(5, &d, &[1; 20]).unwrap();
    assert!(w.send("rotate", &[w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp + 1, &sig)], &[]).is_err(), "expiry not the signed one");
    // The seat and the new key's record (review K1): no log of the keys it held.
    let rot = w.ix.rotate_seat_root(w.payer.pubkey(), w.seat, &new_pk, exp, &sig);
    let record = w.ix.pdas.key(&new_pk);
    assert_eq!(rot.accounts.iter().map(|m| m.address).collect::<Vec<_>>(), [w.payer.pubkey(), w.seat, record, pqtlsn_sol_client::SYSTEM]);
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
    let p = w.prover.insecure_clone();
    let leaf = w.leaf();
    let e = w.commit_signed(req, &s, &p, seat_key(), leaf).unwrap_err();
    assert!(e.contains("Custom(5)"), "endorsed under the rotated-out key: {e}");
    w.commit_signed(req, &s, &p, &new, 30).unwrap();
    w.release(req, &s).unwrap();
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
    let spent = w.leaves;
    w.release(req, &s).unwrap();
    let rotation = |w: &World, epoch: u32, to: &[u8; 40], exp: u64| {
        pqtlsn_sol_wire::ix::Rotation {
            program_id: w.program,
            seat: w.seat,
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
    // The leaf of the first endorsement stays spent for the current key.
    let req = w.create_request(82, &price_query());
    let sats = [0x82; 32];
    let s = canned::session(&w.context(req), sats, [82; 32], canned::records(&spec, &sats));
    let p = w.prover.insecure_clone();
    let e = w.commit_signed(req, &s, &p, seat_key(), spent).unwrap_err();
    assert!(e.contains("Custom(6)"), "the leaf endorsed a commitment under this key: {e}");
    // Away to a new key and back: the way back is refused.
    let new = JortsKey::generate([0x83; 32], [0x84; 20], 10);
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
        let e = w.send("create_seat", &[w.ix.create_seat(owner.pubkey(), &GENESIS, &held, 10, SEAT_EXPIRY, &LINK_KEY)], &[&owner]).unwrap_err();
        assert!(e.contains(used), "{e}");
    }
    let fresh = other_key().public_key();
    w.send("create_seat", &[w.ix.create_seat(owner.pubkey(), &GENESIS, &fresh, 10, SEAT_EXPIRY, &LINK_KEY)], &[&owner]).unwrap();
}

/// Whether the seat account's own bytes (`seat::opening`: genesis, first Jorts key and expiry, link
/// key) and owner derive its address under the program: what a prover checks before it takes the
/// link key (`pqtlsn_sol_seat::chain::opened_link_key`).
fn opens_its_own_address(w: &World) -> bool {
    use pqtlsn_sol_wire::account::seat as st;
    let d = w.data(&w.seat);
    let owner: [u8; 32] = d[st::OWNER..st::OWNER + 32].try_into().unwrap();
    let digest = st::digest(&Keccak256, &owner, &st::opening(&d).expect("a live seat")).unwrap();
    pda(&[pqtlsn_sol_wire::account::SEAT_SEED, &digest], &w.program) == w.seat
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
    let e = w.release(req, &s).unwrap_err();
    assert!(e.contains(expired), "a release in the expiring slot: {e}");
    let new = JortsKey::generate([0x85; 32], [0x86; 20], 10);
    let new_pk = new.public_key();
    let d = pqtlsn_sol_wire::ix::Rotation {
        program_id: w.program,
        seat: w.seat,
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
    w.warp(slot + 1);
    assert!(w.release(req, &s).is_err(), "expired seat");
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
    w.warp(w.now().0 + 1);
    assert!(w.settle(req).is_err(), "before the deadline");
    w.warp(w.now().0 + 3_000);
    assert!(w.release(req, &s).is_err(), "a release after the deadline");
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
    w.release(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED);
    // The prover opens nothing; long after the deadline the request is still released, not lost.
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    w.warp(deadline + 100_000);
    assert!(w.settle(req).is_err(), "released and not opened: nothing to settle yet");
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let (br, bp) = (w.balance(&w.requester_token), w.balance(&w.prover_token));
    w.settle(req).unwrap();
    assert_eq!((w.balance(&w.requester_token) - br, w.balance(&w.prover_token) - bp), (0, PROVER_FEE));
    assert_eq!(w.earned(), SEAT_FEE);
}

/// A release that lands in the last slot of its window (the commit-by slot the seat signed plus
/// `RELEASE_WINDOW_SLOTS`): the response opens after it, and the prover is paid as usual.
#[test]
fn a_release_in_the_last_slot_of_its_window_opens_and_pays() {
    let mut w = World::new();
    let req = w.create_request(14, &price_query());
    let sats = [0x14; 32];
    let s = canned::session(&w.context(req), sats, [14; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":7}}")), &sats));
    w.commit(req, &s).unwrap();
    let end = w.release_end(&req);
    w.warp(end);
    w.release(req, &s).unwrap();
    w.warp(end + 10);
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
    let mut w = World::new();
    // v1 transactions, as devnet and mainnet take: the prover's upload and `Commit` are one.
    w.v1 = true;
    let consumer_prog = [0xc0; 32];
    let so = consumer_so();
    w.svm.add_program_from_file(consumer_prog, so).expect("the example consumer built for LiteSVM (sol/client/tests/escrow.rs says how)");
    let consumer = pda(&[L::SEED], &consumer_prog);
    let p = w.payer.pubkey();
    // Name the payer the consumer's upgrade authority.
    let pd = program_data(&consumer_prog);
    let mut a = w.svm.get_account(&pd).unwrap();
    a.data[12] = 1;
    a.data[13..45].copy_from_slice(&p);
    w.svm.set_account(pd, a).unwrap();
    let url = b"https://api.example.com/v1/price?symbol=DREGG";
    let (pdas, set) = (w.ix.pdas, w.seat);
    let init_data_with = |q: &Query, (records, bytes): (u16, u32)| {
        let mut d = vec![0u8];
        d.extend(600u32.to_le_bytes());
        d.extend(p);
        for v in [PROVER_FEE, SEAT_FEE, 2_000] {
            d.extend(v.to_le_bytes());
        }
        // No response check: the consumer's requests take no bond here.
        d.push(0);
        d.extend(records.to_le_bytes());
        d.extend(bytes.to_le_bytes());
        d.extend(set);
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
    let limits = rq::default_limits(1);
    let init_data = |q: &Query| init_data_with(q, limits);
    let init = |who: Address, d: Vec<u8>| Instruction {
        program: consumer_prog,
        accounts: vec![
            AccountMeta::writable_signer(who),
            AccountMeta::writable(consumer),
            AccountMeta::readonly(pqtlsn_sol_client::SYSTEM),
            AccountMeta::readonly(pd),
        ],
        data: d,
    };
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 10_000_000_000).unwrap();
    assert!(w.send("consumer_init", &[init(stranger.pubkey(), init_data(&price_query()))], &[&stranger]).is_err(), "not the upgrade authority");
    // Its requests declare their limits: none (0, which the program would store as the largest)
    // and one past the largest are refused; the control, the expected response's, is taken below.
    for none in [(0, limits.1), (limits.0, 0), (rq::LARGEST_RECORDS + 1, limits.1)] {
        assert!(w.send("consumer_init", &[init(p, init_data_with(&price_query(), none))], &[]).is_err(), "{none:?}");
    }
    // Lamports sent to the consumer's address beforehand do not block its creation (F5).
    w.svm.airdrop(&consumer, 1_000_000).unwrap();
    w.send("consumer_init", &[init(p, init_data(&price_query()))], &[]).unwrap();
    let consumer_token = token_acct(&mut w.svm, &consumer, 10 * ESCROWED);

    let m = |a: Address, wr: bool| if wr { AccountMeta::writable(a) } else { AccountMeta::readonly(a) };
    let ask = |w: &World, asker: Address, nonce: u64| {
        let (req, bumps) = w.ix.pdas.request_bumps(&consumer, nonce);
        Instruction {
            program: consumer_prog,
            accounts: vec![
                AccountMeta::writable_signer(asker),
                m(consumer, false),
                m(req, true),
                m(w.ix.pdas.escrow(&req), true),
                m(w.seat, true),
                m(consumer_token, true),
                m(DREGG_MINT_MAINNET, false),
                m(TOKEN_2022, false),
                m(pqtlsn_sol_client::SYSTEM, false),
                m(w.program, false),
                m(w.builder_token, false),
                m(w.ix.pdas.template(&consumer, &req), true),
            ],
            data: [&[1u8][..], &nonce.to_le_bytes(), &[bumps.request, bumps.escrow]].concat(),
        }
    };
    assert!(w.send_signed_v0("consumer_ask", &[ask(&w, stranger.pubkey(), 76)], &stranger).is_err(), "only the admin asks");
    assert_eq!(w.balance(&consumer_token), 10 * ESCROWED);
    let nonce = 77u64;
    let req = w.ix.pdas.request(&consumer, nonce);
    let flow = w.meter.rows.len();
    w.send_v0("consumer_ask", &[ask(&w, p, nonce)]).unwrap();
    assert_eq!(w.balance(&consumer_token), 9 * ESCROWED);
    let d = w.data(&req);
    assert_eq!(d[rq::SERVER_ID..rq::SERVER_ID + 32], w.server_id, "the server the consumer pinned by name and key");
    assert_eq!(d[rq::TEMPLATE..rq::TEMPLATE + 32], template());
    let tb = w.data(&w.ix.pdas.template(&consumer, &req));
    assert_eq!(
        rq::request_template(&Keccak256, &req, &d, &tb),
        Some(&template_bytes()[..]),
        "a pool prover reads the request from its template buffer, which Ask made"
    );
    assert_eq!(d[rq::QUERY..rq::QUERY + L::QUERY_LEN], price_query().encode()[..], "the consumer's own query");
    let asked = pqtlsn_sol_wire::fees::Asked::of_request(&d).unwrap();
    assert_eq!((asked.max_records, asked.max_bytes), limits, "the limits Init pinned, not the largest");

    let cix = ConsumerIx { program: consumer_prog, ix: w.ix };
    let use_ix = |nonce: u64| cix.use_answer(nonce);
    assert!(w.send("consumer_use", &[use_ix(nonce)], &[]).is_err(), "not fulfilled yet");

    // A prover commits; the seat's release carries the first `Open`, which opens it whole.
    w.warp(w.now().0 + 1);
    let sats = [0x61; 32];
    let mut spec = canned::Spec::new(&http(&body_of(500)));
    spec.tickets = 1;
    let s = canned::session(&w.context(req), sats, [0x77; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    let me = w.payer.pubkey();
    let both = w.ix.release_and_open(me, req, w.seat, &s.masked(), &s.token, &w.data(&req)).expect("a committed request names its buffer");
    w.send("release+open", &both, &[]).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    // The answer as the request holds it, for the read-path checks below once it is closed.
    let fulfilled = w.svm.get_account(&req).unwrap();

    // The admin takes the answer, settles, closes the response buffer and closes the request by
    // CPI, in one transaction (`pqtlsn-sol consumer use`): only the admin, the rent only to whoever
    // paid it, and the request must be one that settles (the transaction is the parts or nothing).
    let close_alone = cix.close(p, req, consumer_token, p);
    assert!(w.send("consumer_close", &[close_alone], &[]).is_err(), "not settled yet");
    let settle = w.ix.settle(req, set, w.prover_token, consumer_token, w.seat_token);
    let d = w.data(&req);
    let merged = |admin: Address| cix.use_and_close(admin, nonce, false, &d, vec![settle.clone()], consumer_token).unwrap();
    assert!(w.send_signed_v0("consumer_use+settle+close", &merged(stranger.pubkey()), &stranger).is_err(), "only the admin closes");
    let mut wrong_payer = merged(p);
    *wrong_payer.last_mut().unwrap() = cix.close(p, req, consumer_token, stranger.pubkey());
    assert!(w.send("consumer_use+settle+close", &wrong_payer, &[]).is_err(), "the rent goes to whoever paid it");
    assert_eq!(w.state(&req), rq::FULFILLED, "nothing of a refused transaction landed");
    // The request's, its escrow's and its template buffer's: the admin paid all three at `Ask`.
    let rent = w.lamports(&req) + w.lamports(&pdas.escrow(&req)) + w.lamports(&pdas.template(&consumer, &req));
    let (before, bp) = (w.lamports(&p), w.balance(&w.prover_token));
    let cu = w.send("consumer_use+settle+close", &merged(p), &[]).unwrap();
    println!("consumer Use + Settle + CloseBuffer + Close, one transaction: {cu} CU");
    let c = w.data(&consumer);
    assert_eq!(u64::from_le_bytes(c[L::PRICE_MICRO..L::PRICE_MICRO + 8].try_into().unwrap()), 42_100);
    assert_eq!(w.lamports(&req), 0);
    assert_eq!(w.lamports(&p) + tx_fee(1), before + rent, "the admin's rent is back");
    assert_eq!(w.balance(&w.prover_token) - bp, PROVER_FEE, "the prover paid");
    // Ask, commit, release with the first open, and the admin's use and close: four transactions.
    let sent: Vec<&str> = w.meter.rows[flow..].iter().map(|r| r.0.as_str()).collect();
    assert_eq!(sent, ["consumer_ask", "commit", "release+open", "consumer_use+settle+close"]);

    // `Use` alone, anyone's, on the answer placed back at addresses the consumer reads: it finds
    // its request by the bump the request stores.
    let place = |w: &mut World, nonce: u64, f: &dyn Fn(&mut Vec<u8>)| {
        let (at, bump) =
            soltx::find_program_address(&[pqtlsn_sol_wire::account::REQUEST_SEED, consumer.as_ref(), &nonce.to_le_bytes()], &w.program).unwrap();
        let mut a = fulfilled.clone();
        a.data[rq::BUMP] = bump;
        a.data[rq::NONCE..rq::NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
        f(&mut a.data);
        w.svm.set_account(at, a).unwrap();
    };
    // sol-review-3 L3: the same answer again is refused (never older than the price held).
    place(&mut w, 78, &|_| {});
    assert!(w.send("consumer_use", &[use_ix(78)], &[]).is_err(), "not newer than the price held");
    // A request at its address with another bump than its own is not read.
    let date = u64::from_le_bytes(fulfilled.data[rq::RESULT_DATE..rq::RESULT_DATE + 8].try_into().unwrap());
    let newer = |d: &mut Vec<u8>| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&(date + 1).to_le_bytes());
    place(&mut w, 78, &|d| {
        newer(d);
        d[rq::BUMP] = d[rq::BUMP].wrapping_sub(1);
    });
    assert!(w.send("consumer_use", &[use_ix(78)], &[]).is_err(), "another bump");
    // An answer to another query (another numeric field of the same server) at an address the
    // consumer would read is refused; the same account with the consumer's own query is taken.
    let other = Query::json(b"application/json", &[Seg::Key(b"data"), Seg::Key(b"volume")], TYPE_NUMBER, 1 << 20, true).unwrap();
    place(&mut w, 78, &|d| {
        newer(d);
        d[rq::QUERY..rq::QUERY + L::QUERY_LEN].copy_from_slice(&other.encode());
    });
    assert!(w.send("consumer_use", &[use_ix(78)], &[]).is_err(), "an answer to another query");
    // Coordinator Q11: another seat, another requester. (Either engine: design D5.)
    let refused_with = |w: &mut World, f: &dyn Fn(&mut Vec<u8>)| {
        place(w, 78, &|d| {
            newer(d);
            f(d);
        });
        w.send("consumer_use", &[use_ix(78)], &[]).is_err()
    };
    assert!(refused_with(&mut w, &|d| d[rq::SEAT..rq::SEAT + 32].copy_from_slice(&[9; 32])), "another seat");
    assert!(refused_with(&mut w, &|d| d[rq::REQUESTER..rq::REQUESTER + 32].copy_from_slice(&[9; 32])), "another requester");
    place(&mut w, 78, &newer);
    let cu = w.send("consumer_use", &[use_ix(78)], &[]).unwrap();
    println!("consumer Use (read path, no CPI): {cu} CU");
    place(&mut w, 76, &|_| {});
    assert!(w.send("consumer_use", &[use_ix(76)], &[]).is_err(), "the older answer cannot roll the price back");
    // Review K6: a Date after the chain's clock is refused (else it holds off every honest newer
    // answer until then); one at the clock's own second is taken.
    let now = w.now().1 as u64;
    for (date, taken) in [(now + 86_400, false), (now + 1, false), (now, true)] {
        place(&mut w, 79, &|d| d[rq::RESULT_DATE..rq::RESULT_DATE + 8].copy_from_slice(&date.to_le_bytes()));
        let r = w.send("consumer_use", &[use_ix(79)], &[]);
        assert_eq!(r.is_ok(), taken, "a Date {}s after the clock: {r:?}", date - now);
        if !taken {
            assert!(r.unwrap_err().contains("Custom(3)"));
        }
    }
    assert_eq!(u64::from_le_bytes(w.data(&consumer)[L::PRICE_DATE..L::PRICE_DATE + 8].try_into().unwrap()), now);

    // The admin closes the consumer: its rent back (it held 1,888 B), and nobody else may.
    assert!(w.send_signed_v0("consumer_close_consumer", &[cix.close_consumer(stranger.pubkey())], &stranger).is_err(), "only the admin");
    let (held, before) = (w.lamports(&consumer), w.lamports(&p));
    assert_eq!(held, w.svm.minimum_balance_for_rent_exemption(L::LEN));
    w.send("consumer_close_consumer", &[cix.close_consumer(p)], &[]).unwrap();
    assert_eq!((w.lamports(&consumer), w.lamports(&p) + tx_fee(1)), (0, before + held), "the consumer's rent back to its admin");
    assert!(w.send("consumer_use", &[use_ix(79)], &[]).is_err(), "a closed consumer takes no answer");
}

/// The admin closes the consumer and the attested policy its upgrade authority pinned, in one
/// instruction: both rents back to the admin (the policy's 516 B, the consumer's 1,888 B), and a
/// policy account at another address is refused.
#[test]
fn consumer_close_returns_the_consumer_and_its_policy_rent_to_the_admin() {
    use pqtlsn_sol_consumer::{attested::AttestWant, attested_policy as P, layout as L};
    let mut w = World::new();
    let consumer_prog = [0xc0; 32];
    w.svm.add_program_from_file(consumer_prog, consumer_so()).expect("the example consumer built for LiteSVM (sol/client/tests/escrow.rs says how)");
    let p = w.payer.pubkey();
    let pd = program_data(&consumer_prog);
    let mut a = w.svm.get_account(&pd).unwrap();
    a.data[12] = 1;
    a.data[13..45].copy_from_slice(&p);
    w.svm.set_account(pd, a).unwrap();
    let cix = ConsumerIx { program: consumer_prog, ix: w.ix };
    let mut init = vec![0u8];
    init.extend(600u32.to_le_bytes());
    init.extend(p);
    for v in [PROVER_FEE, SEAT_FEE, 2_000u64] {
        init.extend(v.to_le_bytes());
    }
    init.push(0);
    let (records, bytes) = pqtlsn_sol_wire::account::request::default_limits(1);
    init.extend(records.to_le_bytes());
    init.extend(bytes.to_le_bytes());
    init.extend([0u8; 32]);
    init.extend(SPKI);
    init.push(SERVER_NAME.len() as u8);
    init.extend(SERVER_NAME);
    let tpl = template_bytes();
    init.extend((tpl.len() as u16).to_le_bytes());
    init.extend(&tpl);
    let url = b"https://api.example.com/v1/price?symbol=DREGG";
    init.extend((url.len() as u16).to_le_bytes());
    init.extend(url);
    init.extend(price_query().encode());
    let accounts = vec![
        AccountMeta::writable_signer(p),
        AccountMeta::writable(cix.account()),
        AccountMeta::readonly(pqtlsn_sol_client::SYSTEM),
        AccountMeta::readonly(pd),
    ];
    w.send("consumer_init", &[Instruction { program: consumer_prog, accounts, data: init }], &[]).unwrap();
    let want = AttestWant {
        root: [7; 32],
        images: &[[1; 32]],
        platforms: &[[2; 32]],
        min_tcb_date: 0,
        up_to_date_only: false,
        min_tcb_eval: 0,
        refused_advisories: &[],
        fmspcs: &[],
        ppid_hashes: &[],
        mrowners: &[],
        classical_until: i64::MAX,
    };
    let mut body = [0u8; P::INIT_MAX];
    let n = P::init_data(&want, &mut body).unwrap();
    let accounts = vec![
        AccountMeta::writable_signer(p),
        AccountMeta::writable(cix.policy()),
        AccountMeta::readonly(pqtlsn_sol_client::SYSTEM),
        AccountMeta::readonly(pd),
    ];
    w.send("consumer_init_attested", &[Instruction { program: consumer_prog, accounts, data: [&[4u8][..], &body[..n]].concat() }], &[]).unwrap();
    let (c, pol) = (w.lamports(&cix.account()), w.lamports(&cix.policy()));
    assert_eq!((w.data(&cix.account()).len(), w.data(&cix.policy()).len()), (L::LEN, P::LEN));
    assert_eq!((L::LEN, P::LEN), (1_888, 516));
    // Another account where the policy goes: refused, nothing closed.
    let mut wrong = cix.close_consumer(p);
    wrong.accounts[1] = AccountMeta::writable(unique());
    assert!(w.send("consumer_close_consumer", &[wrong], &[]).is_err(), "not the policy's address");
    let before = w.lamports(&p);
    w.send("consumer_close_consumer", &[cix.close_consumer(p)], &[]).unwrap();
    assert_eq!((w.lamports(&cix.account()), w.lamports(&cix.policy())), (0, 0));
    assert_eq!(w.lamports(&p) + tx_fee(1), before + c + pol, "both rents to the admin");
}

/// Anyone may send lamports to the consumer's attested-policy address before its upgrade
/// authority pins the policy; `InitAttested` still creates it (the prefunding grief `Init`
/// already survives).
#[test]
fn consumer_attested_policy_is_created_at_a_prefunded_address() {
    use pqtlsn_sol_consumer::{attested::AttestWant, attested_policy as P};
    let mut w = World::new();
    let consumer_prog = [0xc0; 32];
    let so = consumer_so();
    w.svm.add_program_from_file(consumer_prog, so).expect("the example consumer built for LiteSVM (sol/client/tests/escrow.rs says how)");
    let p = w.payer.pubkey();
    let pd = program_data(&consumer_prog);
    let mut a = w.svm.get_account(&pd).unwrap();
    a.data[12] = 1;
    a.data[13..45].copy_from_slice(&p);
    w.svm.set_account(pd, a).unwrap();
    let policy = pda(&[P::SEED], &consumer_prog);
    w.svm.airdrop(&policy, 1_000_000).unwrap();
    let want = AttestWant {
        root: [7; 32],
        images: &[[1; 32]],
        platforms: &[[2; 32]],
        min_tcb_date: 0,
        up_to_date_only: false,
        min_tcb_eval: 0,
        refused_advisories: &[],
        fmspcs: &[],
        ppid_hashes: &[],
        mrowners: &[],
        classical_until: i64::MAX,
    };
    let mut body = [0u8; P::INIT_MAX];
    let n = P::init_data(&want, &mut body).unwrap();
    let ix = Instruction {
        program: consumer_prog,
        accounts: vec![
            AccountMeta::writable_signer(p),
            AccountMeta::writable(policy),
            AccountMeta::readonly(pqtlsn_sol_client::SYSTEM),
            AccountMeta::readonly(pd),
        ],
        data: [&[4u8][..], &body[..n]].concat(),
    };
    w.send("consumer_init_attested", &[ix], &[]).unwrap();
    let acc = w.svm.get_account(&policy).unwrap();
    assert_eq!(acc.owner.to_bytes(), consumer_prog);
    assert_eq!(P::Policy::read(&acc.data).unwrap().want(), want);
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
    let close = |w: &mut World, to: Address| w.send("close", &[w.ix.close_request(r.pubkey(), req, &w.data(&req), rt, to).unwrap()], &[&r]);
    assert!(close(&mut w, payer).is_err(), "not settled");
    // Expire it uncommitted (past the deadline) and settle.
    w.warp(w.now().0 + DEADLINE_IN + 1);
    w.settle(req).unwrap();
    assert!(close(&mut w, r.pubkey()).is_err(), "the rent is not the requester's");
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let e = w.send_signed_v0("close", &[w.ix.close_request(stranger.pubkey(), req, &w.data(&req), rt, payer).unwrap()], &stranger).unwrap_err();
    assert!(e.contains("Custom(13)"), "a stranger, inside the close grace: {e}");
    let rent = w.lamports(&req) + w.lamports(&w.ix.pdas.escrow(&req)) + w.lamports(&w.ix.pdas.template(&r.pubkey(), &req));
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
    let gone = unique();
    // Fulfilled: nothing owed to the requester, whose account does not exist.
    let req = happy(&mut w, 97, &canned::Spec::new(&http("{\"data\":{\"price\":7}}")));
    let (bp, bs) = (w.balance(&w.prover_token), w.earned());
    w.settle_with(req, gone).unwrap();
    assert_eq!((w.balance(&w.prover_token) - bp, w.earned() - bs), (PROVER_FEE, SEAT_FEE));
    // No answer: the seat is paid; the requester's refund (the prover fee and its share) waits in
    // the escrow, here because the requester closed its account.
    let q = price_query().encode();
    let req = w.create(&pqtlsn_sol_wire::ix::CreateRequest { prover_pay: rq::PAY_ON_MATCH, ..w.pool_terms(98, &q, DEADLINE_IN) }).unwrap();
    let sats = [0x98; 32];
    let s = canned::session(
        &w.context(req),
        sats,
        [98; 32],
        canned::records(&canned::Spec::new(b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n"), &sats),
    );
    w.commit(req, &s).unwrap();
    w.release(req, &s).unwrap();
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
    assert!(
        w.send("close", &[w.ix.close_request(r.pubkey(), req, &w.data(&req), other, payer).unwrap()], &[&r]).is_err(),
        "the residue to another's account"
    );
    assert!(
        w.send("close", &[w.ix.close_request(r.pubkey(), req, &w.data(&req), rt, payer).unwrap()], &[&r]).is_err(),
        "the requester's account is gone"
    );
    // The requester has an account again: the close delivers the refund.
    w.svm.set_account(rt, saved).unwrap();
    let br = w.balance(&rt);
    w.send("close", &[w.ix.close_request(r.pubkey(), req, &w.data(&req), rt, payer).unwrap()], &[&r]).unwrap();
    assert_eq!(w.balance(&rt) - br, PROVER_FEE + BUILDER_ON_PROVER);
    assert_eq!(w.lamports(&escrow), 0);
}

/// Review 2.3: a seat's owner closes it whenever it chooses; requests others created naming it hold
/// nothing up. The account closes and its whole rent goes back to the owner; each request it served
/// recorded the owner at `Commit`, so a request the seat released before the close settles as
/// usual, its seat fee to the owner. A committed request whose seat closed is never released and
/// expires with every amount back; a request created after the close is refused.
#[test]
fn a_seat_closes_at_once_and_what_named_it_settles_or_expires() {
    let mut w = World::new();
    let owner = w.seat_owner.insecure_clone();
    let close = |w: &mut World, k: &Keypair| {
        let ix = w.ix.close_seat(k.pubkey(), w.seat);
        w.send("close_seat", &[ix], &[k])
    };
    // Released and concluded, not settled; committed, not released; open, never committed.
    let done = happy(&mut w, 91, &canned::Spec::new(&http("{\"data\":{\"price\":9}}")));
    let waiting = w.create_request(93, &price_query());
    let sats = [0x93; 32];
    let s = canned::session(&w.context(waiting), sats, [93; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":9}}")), &sats));
    w.commit(waiting, &s).unwrap();
    let q = price_query().encode();
    let uncommitted = w.create(&w.pool_terms(94, &q, DEADLINE_IN)).unwrap();
    let stranger = Keypair::new();
    w.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    assert!(close(&mut w, &stranger).is_err(), "only the owner");
    for r in [done, waiting] {
        assert_eq!(w.data(&r)[rq::SEAT_OWNER..rq::SEAT_OWNER + 32], owner.pubkey()[..], "Commit records the serving seat's owner");
    }
    assert_eq!(w.data(&uncommitted)[rq::SEAT_OWNER..rq::SEAT_OWNER + 32], [0; 32], "an uncommitted request has none");
    let rent = w.lamports(&w.seat);
    assert_eq!(rent, w.svm.minimum_balance_for_rent_exemption(pqtlsn_sol_wire::account::seat::len(10)), "a seat's rent");
    let before = w.lamports(&owner.pubkey());
    close(&mut w, &owner).unwrap();
    // The account is gone, and its whole rent is back with the owner.
    assert_eq!((w.lamports(&w.seat), w.data(&w.seat).len()), (0, 0), "nothing stays at the address");
    assert_eq!(w.lamports(&owner.pubkey()), before + rent);
    // The release that landed before the close is paid to the owner the request recorded.
    w.settle(done).unwrap();
    assert_eq!(w.earned(), SEAT_FEE);
    // The committed request is never released now, and expires with everything back.
    assert!(w.release(waiting, &s).is_err(), "a closed seat releases nothing");
    let br = w.balance(&w.requester_token);
    w.settle_late(waiting).unwrap();
    assert_eq!(w.data(&waiting)[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_SEAT_SILENT.to_le_bytes());
    assert_eq!((w.balance(&w.requester_token) - br, w.earned()), (ESCROWED, SEAT_FEE));
    // The open one may still be committed, but nothing it commits is released; at its deadline it
    // expires as any unreleased request does.
    w.warp(u64::from_le_bytes(w.data(&uncommitted)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap()) + 1);
    let br = w.balance(&w.requester_token);
    w.settle(uncommitted).unwrap();
    assert_eq!(w.balance(&w.requester_token) - br, ESCROWED);
    // Nothing new names it.
    assert!(w.create_self(96, &price_query()).is_err());
    assert!(close(&mut w, &owner).is_err(), "closed once");
}

/// Design row 5 (mode A, D4): a requester that is its own prover creates its request with no prover
/// fee and no listed prover. Only it commits, and settlement pays the seat and nothing else.
#[test]
fn a_self_proving_request_is_committed_by_its_requester_alone_and_pays_only_the_seat() {
    let mut w = World::new();
    let q = price_query().encode();
    // Terms that do not fit the mode are refused.
    for (what, f) in [
        ("a prover fee", &(|t: &mut pqtlsn_sol_wire::ix::CreateRequest| t.prover_fee = 1) as &dyn Fn(&mut pqtlsn_sol_wire::ix::CreateRequest)),
        ("a listed prover", &|t| t.provers = &[[7; 32]]),
        ("a prover paid only on a match", &|t| t.prover_pay = rq::PAY_ON_MATCH),
    ] {
        let mut t = pqtlsn_sol_wire::ix::CreateRequest {
            prover_fee: 0,
            mode: rq::MODE_SELF,
            shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
            ..w.pool_terms(1, &q, DEADLINE_IN)
        };
        f(&mut t);
        let e = w.create(&t).unwrap_err();
        assert!(e.contains("Custom(24)"), "{what}: {e}");
    }
    let br = w.balance(&w.requester_token);
    let req = w.create_self(100, &price_query()).unwrap();
    assert_eq!(br - w.balance(&w.requester_token), SEAT_FEE + BUILDER_ON_SEAT, "the seat fee and its builders' share only");
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::MODE]), (rq::OPEN, rq::MODE_SELF));
    let now = w.now().0;
    assert!(rq::may_commit(&d, &w.requester.pubkey(), now) && !rq::may_commit(&d, &w.prover.pubkey(), now));
    assert_eq!(d[rq::TEMPLATE_LEN..rq::TEMPLATE_LEN + 2], [0, 0], "mode A keeps its template to itself: no template buffer");
    let sats = [0x64; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats);
    // Another key's session and commitment: refused.
    let s = canned::session(&w.context(req), sats, [100; 32], records.clone());
    let e = w.commit(req, &s).unwrap_err();
    assert!(e.contains("Custom(27)"), "a commit by any other key: {e}");
    let mut ctx = w.context(req);
    ctx.submitter = w.requester.pubkey();
    let s = canned::session(&ctx, sats, [100; 32], records);
    let r = w.requester.insecure_clone();
    w.commit_by(req, &s, &r).unwrap();
    w.release(req, &s).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
    let (bp, br, bb) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.built());
    w.settle(req).unwrap();
    assert_eq!(w.balance(&w.prover_token), bp, "no prover fee: the requester is the prover");
    assert_eq!(w.balance(&w.requester_token), br, "nothing back: the seat released");
    assert_eq!(w.earned(), SEAT_FEE);
    assert_eq!(w.built() - bb, BUILDER_ON_SEAT, "the builders' share of the seat fee");
    // Uncommitted by the deadline: every fee back.
    let req = w.create_self(101, &price_query()).unwrap();
    w.warp(w.now().0 + 1);
    assert!(w.settle(req).is_err(), "only the deadline ends it");
    w.warp(w.now().0 + DEADLINE_IN);
    let (br, bb) = (w.balance(&w.requester_token), w.built());
    w.settle(req).unwrap();
    assert_eq!(w.data(&req)[rq::RESULT_CODE..rq::RESULT_CODE + 4], rq::EXPIRED_UNCOMMITTED.to_le_bytes());
    assert_eq!(w.balance(&w.requester_token) - br, SEAT_FEE + BUILDER_ON_SEAT);
    assert_eq!(w.built(), bb, "expired: the builders are paid nothing");
}

/// A pool request's template lives in its template buffer (round 3): the program takes the buffer
/// only if its bytes hash to the digest the statement must carry, freezes it at creation (its head
/// names the request), the request account carries no template bytes, a prover reads the
/// template back from the buffer, and closing the settled request closes the buffer, its rent to
/// the request's payer.
#[test]
fn a_pool_requests_template_lives_in_its_buffer_under_the_digest_the_program_recomputes() {
    let mut w = World::new();
    let q = price_query().encode();
    let mut off = template_bytes();
    let n = off.len();
    off[n - 10] ^= 1;
    let seat = w.seat;
    let e = w.create_with_template(&w.pool_terms(110, &q, DEADLINE_IN), &[seat], &off).unwrap_err();
    assert!(e.contains("Custom(23)"), "one byte off the digest: {e}");
    let r = w.requester.insecure_clone();
    let req = w.ix.pdas.request(&r.pubkey(), 110);
    let buffer = w.ix.pdas.template(&r.pubkey(), &req);
    assert!(w.svm.get_account(&buffer).is_none_or(|a| a.lamports == 0), "the refused upload is closed");
    let req = w.create(&w.pool_terms(110, &q, DEADLINE_IN)).unwrap();
    let d = w.data(&req);
    assert_eq!(rq::request_template(&Keccak256, &req, &d, &w.data(&buffer)), Some(&template_bytes()[..]), "a prover reads it from the buffer");
    assert_eq!(&w.data(&buffer)[..32], &req[..], "the head names the request: no write takes it now");
    assert!(w.send("write", &[w.ix.write_template(r.pubkey(), req, 0, b"X")], &[&r]).is_err(), "frozen at creation");
    assert_eq!(d.len(), pqtlsn_sol_program::tail::len(1, 1), "the account carries no template bytes");
    let sats = [0x6e; 32];
    let s = canned::session(&w.context(req), sats, [110; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s).unwrap();
    w.open(req).unwrap();
    w.settle(req).unwrap();
    let rent = w.lamports(&buffer);
    assert!(rent > 0);
    let before = w.lamports(&w.payer.pubkey());
    let d = w.data(&req);
    w.send("close", &w.ix.close_settled(r.pubkey(), req, &d, w.requester_token).unwrap(), &[&r]).unwrap();
    assert!(w.svm.get_account(&buffer).is_none_or(|a| a.lamports == 0), "the template buffer closes with the request");
    assert!(w.lamports(&w.payer.pubkey()) > before + rent, "its rent, the request's and the escrow's to the payer (less the fee)");
}

/// The seat account names the seat's ML-DSA-87 link key, the one key a prover of a request naming
/// the seat runs its session with (the whole-system read's F1: before, a prover took the key from
/// the far end's hello). `CreateSeat` writes what its owner signed; another link key is another
/// address; the bytes `CreateSeat` carried before the link key are refused.
#[test]
fn a_seat_account_names_its_link_key() {
    use pqtlsn_sol_wire::account::seat as st;
    let mut w = World::new();
    let owner = w.seat_owner.insecure_clone();
    assert_eq!(w.data(&w.seat).len(), st::len(10));
    assert_eq!(st::link_key(&w.data(&w.seat)), Some(LINK_KEY));
    let other = [0x2d; 32];
    assert_ne!(
        w.ix.pdas.seat(&owner.pubkey(), &GENESIS, &seat_key().public_key(), 10, SEAT_EXPIRY, &other),
        w.seat,
        "another link key, another seat"
    );
    let mut short = w.ix.create_seat(owner.pubkey(), &GENESIS, &other_key().public_key(), 10, SEAT_EXPIRY, &other);
    short.data.truncate(1 + 80);
    assert!(w.send("no_link_key", &[short], &[&owner]).is_err());
}

/// A seat's address names its contents (public-data incentives study, 4.4): an owner that
/// closes an idle seat cannot put another key behind the address a consumer pinned, nor bring the
/// same contents back (which would undo its rotations): those carry the seat's first key, whose
/// record outlives the seat (`KEY_USED`). And nobody creates a seat in another's name.
#[test]
fn a_closed_seat_cannot_come_back_at_its_address() {
    let mut w = World::new();
    let owner = w.seat_owner.insecure_clone();
    let pinned = w.seat;
    let rent = w.lamports(&pinned);
    let before = w.lamports(&owner.pubkey());
    w.send("close_seat", &[w.ix.close_seat(owner.pubkey(), pinned)], &[&owner]).unwrap();
    // Nothing stays at the address; the whole rent is back with the owner.
    assert_eq!((w.lamports(&pinned), w.data(&pinned).len()), (0, 0));
    assert_eq!(w.lamports(&owner.pubkey()), before + rent);
    // Another key: another address, never the pinned one.
    let pk = other_key().public_key();
    assert_ne!(w.ix.pdas.seat(&owner.pubkey(), &GENESIS, &pk, 10, SEAT_EXPIRY, &LINK_KEY), pinned);
    w.send("create_seat", &[w.ix.create_seat(owner.pubkey(), &GENESIS, &pk, 10, SEAT_EXPIRY, &LINK_KEY)], &[&owner]).unwrap();
    // Another key under the pinned address, through the new tag or the retired ones: refused.
    let mut forged = w.ix.create_seat(owner.pubkey(), &GENESIS, &pk, 10, SEAT_EXPIRY + 1, &LINK_KEY);
    forged.accounts[1].address = pinned;
    assert!(w.send("forged_address", &[forged.clone()], &[&owner]).is_err());
    for tag in [3u8, 27] {
        let mut old = forged.clone();
        old.data[0] = tag;
        assert!(w.send("retired_tag", &[old], &[&owner]).is_err(), "tag {tag}");
    }
    // The same contents again, at the pinned address: its first key's record refuses them
    // (KEY_USED), and the address stays empty.
    let same = w.ix.create_seat(owner.pubkey(), &GENESIS, &seat_key().public_key(), 10, SEAT_EXPIRY, &LINK_KEY);
    assert_eq!(same.accounts[1].address, pinned);
    let e = w.send("same_contents", &[same], &[&owner]).unwrap_err();
    assert!(e.contains("Custom(28)"), "{e}");
    assert_eq!((w.lamports(&pinned), w.data(&pinned).len()), (0, 0));
    // A seat in the owner's name, not signed by the owner: refused.
    let mut unsigned = w.ix.create_seat(owner.pubkey(), &GENESIS, &pk, 10, SEAT_EXPIRY + 2, &LINK_KEY);
    unsigned.accounts[0] = AccountMeta::writable(owner.pubkey());
    assert!(w.send("unsigned", &[unsigned], &[]).is_err());
    // A request naming the closed seat is refused.
    assert!(w.create_self(92, &price_query()).is_err());
}

/// Kimi money F1: a buffer's address is known as soon as its request exists, and anyone may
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
        let to = vec![AccountMeta::writable_signer(stranger.pubkey()), AccountMeta::writable(at)];
        w.send("prefund", &[Instruction { program: pqtlsn_sol_client::SYSTEM, accounts: to, data: d }], &[&stranger]).unwrap();
        // What the client sent before: `CreateAccountWithSeed`, refused on a funded address.
        let len = rq::BUFFER_HEAD + ENDORSEMENT_LEN + buf.len();
        let rent = w.svm.minimum_balance_for_rent_exemption(len);
        let seed = rq::buffer_seed(&req);
        let mut d = 3u32.to_le_bytes().to_vec();
        d.extend(p.pubkey());
        d.extend((seed.len() as u64).to_le_bytes());
        d.extend(seed);
        d.extend(rent.to_le_bytes());
        d.extend((len as u64).to_le_bytes());
        d.extend(w.ix.pdas.program);
        let to = vec![AccountMeta::writable_signer(p.pubkey()), AccountMeta::writable(at)];
        let old = Instruction { program: pqtlsn_sol_client::SYSTEM, accounts: to, data: d };
        let statement = s.statement_bytes();
        let commit = w.commitment(req, &p, &s, &statement, &[0; ENDORSEMENT_LEN], &buf).commit();
        let e = w.send("create_with_seed_and_commit", &[old, commit], &[&p]).unwrap_err();
        assert!(e.contains("AccountAlreadyInUse") || e.contains("already in use"), "gift {gift}: {e}");
        w.commit_by(req, &s, &p).unwrap();
        assert_eq!(w.state(&req), rq::COMMITTED, "gift {gift}: committed");
        assert_eq!(w.buffer_of(req), at);
        let acct = w.svm.get_account(&at).unwrap();
        assert_eq!((raw(&acct.owner), acct.data.len()), (w.ix.pdas.program, len));
        assert_eq!(acct.lamports, rent + gift, "gift {gift}: the submitter's rent and the gift");
    }
}

/// A buffer is taken only by a request it was made for: `Commit` takes only the account at
/// `create_with_seed(submitter, buffer_seed(request), program)`, so a buffer its prover made and
/// wrote for one request cannot be taken by another request's commitment (whose submitter would
/// then get its rent at `CloseBuffer`).
#[test]
fn a_buffer_made_for_one_request_cannot_be_taken_by_another() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http("{\"data\":{\"price\":7}}"));
    // The victim: a pool request the prover uploads for.
    let victim = w.create_request(301, &price_query());
    let sats = [0x31; 32];
    let s = canned::session(&w.context(victim), sats, [0x31; 32], canned::records(&spec, &sats));
    let (statement, buf) = (s.statement_bytes(), s.buffer());
    let p = w.prover.insecure_clone();
    let leaf = w.leaf();
    let endorsement = w.endorse(victim, &s, seat_key(), leaf);
    let c = w.commitment(victim, &p, &s, &statement, &endorsement, &buf);
    w.stage(&c, &p).unwrap();
    let victims_buffer = w.ix.pdas.buffer(&p.pubkey(), &victim);
    // The attacker: its own self-proving request, committed with the victim's buffer.
    let attacker = w.requester.insecure_clone();
    let theirs = w.create_self(302, &price_query()).unwrap();
    let sa = canned::session(&w.context_of(theirs, attacker.pubkey()), [0x32; 32], [0x32; 32], canned::records(&spec, &[0x32; 32]));
    let theirs_statement = sa.statement_bytes();
    let leaf = w.leaf();
    let their_endorsement = w.endorse(theirs, &sa, seat_key(), leaf);
    let mut ix = w.commitment(theirs, &attacker, &sa, &theirs_statement, &their_endorsement, &buf).commit();
    ix.accounts[3].address = victims_buffer;
    assert!(w.send("commit_foreign_buffer", &[ix], &[&attacker]).is_err(), "another request's buffer");
    assert_eq!(w.data(&victims_buffer)[..32], [0u8; 32]);
    // The victim commits with it.
    w.send("commit", &[c.commit()], &[&p]).unwrap();
    assert_eq!(w.buffer_of(victim), victims_buffer);
}

/// A pool request asking `queries` of one response.
fn create_multi(w: &mut World, nonce: u64, queries: &[Query]) -> Result<Address, String> {
    let qs: Vec<u8> = queries.iter().flat_map(|q| q.encode()).collect();
    w.create(&w.pool_terms(nonce, &qs, DEADLINE_IN))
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
        w.release(req, &s).unwrap();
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
    assert_eq!(d.len(), pqtlsn_sol_program::tail::len(1, 1), "the template is in its buffer, not the account");

    // Refused at creation: none, nine, a cut query, an invalid one among valid ones.
    let nine = [price; 9];
    assert!(create_multi(&mut w, 123, &nine).is_err(), "nine queries");
    let none = w.pool_terms(124, &[], DEADLINE_IN);
    assert!(w.create(&none).is_err(), "no query");
    let cut: Vec<u8> = [price.encode().to_vec(), price.encode()[..100].to_vec()].concat();
    let cut = w.pool_terms(125, &cut, DEADLINE_IN);
    assert!(w.create(&cut).is_err(), "a cut query");
    let mut bad = symbol.encode();
    bad[36] = 7; // require_date must be 0 or 1
    let bad: Vec<u8> = [price.encode().to_vec(), bad.to_vec()].concat();
    let bad = w.pool_terms(126, &bad, DEADLINE_IN);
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
        w.release(req, &s).unwrap();
        let (mut txs, mut total, mut most) = (0, 0u64, 0u64);
        while w.state(&req) == rq::RELEASED {
            let ix =
                w.ix.open(w.payer.pubkey(), req, &w.data(&req), w.buffer_of(req), pqtlsn_sol_client::open_budget(rq::SUITE_CHACHA20_POLY1305, n));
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

/// A request with the given policy that the world's prover commits: a pool request under the joint
/// shape, and under a tail shape (mode A only) a self-proving request of its own.
fn create_with_policy(w: &mut World, nonce: u64, shape: u8) -> Result<Address, String> {
    let q = &price_query().encode()[..];
    let p = w.prover.insecure_clone();
    // A pool request is joint; a tail is self-proving (the world's prover is then its own
    // requester).
    if shape == rq::SHAPE_JOINT {
        let terms = pqtlsn_sol_wire::ix::CreateRequest { shape, ..w.pool_terms(nonce, q, DEADLINE_IN) };
        return w.create(&terms);
    }
    let terms = pqtlsn_sol_wire::ix::CreateRequest { prover_fee: 0, mode: rq::MODE_SELF, shape, ..w.pool_terms(nonce, q, DEADLINE_IN) };
    let ix = w.ix.create_request(w.payer.pubkey(), p.pubkey(), w.prover_token, &[w.seat], &terms);
    w.send("create_request", &[ix], &[&p])?;
    Ok(w.ix.pdas.request(&p.pubkey(), nonce))
}

/// Item 3: the request's policy (how it is sent) is fixed at creation, read back by
/// `account::answer`, and checked at `Commit` against the statement: its split must be one the
/// shape allows and the combination one the table has (`pqtlsn_sol_wire::policy::serve`). Under a tail shape a 408 is
/// NO_ANSWER (the prover sends the last records itself and could provoke it); under the joint
/// shape it stays UNANSWERED.
#[test]
fn the_request_policy_is_fixed_at_creation_and_checked_at_commit() {
    const SPLIT_PROVER_TAIL: u8 = pqtlsn_wire::table::Split::ProverTail as u8;
    let mut w = World::new();
    // Refused at creation: an unknown shape.
    assert!(create_with_policy(&mut w, 140, 3).is_err(), "unknown shape");

    let resp_408 = b"HTTP/1.1 408 Request Timeout\r\nDate: Wed, 09 Dec 2026 07:00:00 GMT\r\nContent-Length: 0\r\n\r\n".to_vec();
    let run = |w: &mut World, nonce: u64, shape: u8, split: u8, resp: &[u8]| -> Result<Address, String> {
        let req = create_with_policy(w, nonce, shape)?;
        let sats = [nonce as u8; 32];
        let mut s = canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(resp), &sats));
        s.statement.split = split;
        w.commit(req, &s)?;
        w.release(req, &s).unwrap();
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
    // The policy reads back with the answer.
    let req = run(&mut w, 155, rq::SHAPE_PROVER_TAIL, SPLIT_PROVER_TAIL, &http("{\"data\":{\"price\":5}}")).unwrap();
    let d = w.data(&req);
    let a = pqtlsn_sol_wire::account::answer(&d).unwrap();
    assert_eq!(a.shape, rq::SHAPE_PROVER_TAIL);
    assert_eq!(a.mode, rq::MODE_SELF, "a tail is mode A's");
}
/// A commitment on the deadline slot is refused (`DEADLINE`): the seat refuses one there, so it
/// would otherwise be a commitment no seat releases. The control commits one slot earlier.
#[test]
fn a_commitment_on_the_deadline_slot_is_refused() {
    let mut w = World::new();
    let p = w.prover.insecure_clone();
    for (nonce, at_deadline) in [(34u64, true), (35, false)] {
        let req = w.create_request_with(nonce, &price_query(), 400);
        let sats = [nonce as u8; 32];
        let s =
            canned::session(&w.context(req), sats, [nonce as u8; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats));
        let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
        w.warp(deadline - 2);
        let leaf = w.leaf();
        let endorsement = w.endorse(req, &s, seat_key(), leaf);
        let (statement, buf) = (s.statement_bytes(), s.buffer());
        let c = w.commitment(req, &p, &s, &statement, &endorsement, &buf);
        w.stage(&c, &p).unwrap();
        w.warp(if at_deadline { deadline } else { deadline - 1 });
        let r = w.send("commit", &[c.commit()], &[&p]);
        if at_deadline {
            let e = r.unwrap_err();
            assert!(e.contains("Custom(2)"), "a commitment on the deadline slot: {e}");
            assert_eq!(w.state(&req), rq::OPEN);
        } else {
            r.unwrap();
            assert_eq!(w.state(&req), rq::COMMITTED, "the slot before the deadline");
        }
    }
}

/// C8 and the listed prover: a pool request is joint (a tail lets its prover, a stranger, choose
/// the question's body), and a pool request that lists one prover is committed by that key alone,
/// under either suite the program opens; a self-proving request lists none.
#[test]
fn a_pool_request_is_joint_and_only_its_listed_prover_commits_it() {
    let mut w = World::new();
    let q = price_query().encode();
    // A tail shape is the mode's refusal (MODE, 24); a shape no axis has, the policy's (POLICY, 26).
    for (shape, code) in [(rq::SHAPE_PROVER_TAIL, "Custom(24)"), (1, "Custom(26)")] {
        let terms = pqtlsn_sol_wire::ix::CreateRequest { shape, ..w.pool_terms(200 + u64::from(shape), &q, DEADLINE_IN) };
        let e = w.create(&terms).unwrap_err();
        assert!(e.contains(code), "a pool request of shape {shape}: {e}");
    }
    let named = Keypair::new();
    w.svm.airdrop(&named.pubkey(), 1_000_000_000).unwrap();
    let listed = [named.pubkey()];
    let terms = pqtlsn_sol_wire::ix::CreateRequest { provers: &listed, ..w.pool_terms(210, &q, DEADLINE_IN) };
    let req = w.create(&terms).unwrap();
    assert_eq!(rq::provers(&w.data(&req)), Some(&listed[..]));
    let sats = [0x2a; 32];
    let records = canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":4}}")), &sats);
    let s = canned::session(&w.context(req), sats, [0x2a; 32], records.clone());
    let e = w.commit(req, &s).unwrap_err();
    assert!(e.contains("Custom(27)"), "a key the request does not name: {e}");
    assert_eq!(w.state(&req), rq::OPEN);
    let s = canned::session(&w.context_of(req, named.pubkey()), sats, [0x2a; 32], records);
    w.commit_by(req, &s, &named).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], &d[rq::SUBMITTER..rq::SUBMITTER + 32]), (rq::COMMITTED, &named.pubkey()[..]));
    // Unchecked: the commitment posts no bond, and the escrow holds the fees and nothing else.
    assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), ESCROWED);
    // The same under AES-128-GCM (a server that refuses ChaCha20-Poly1305): the listed prover
    // commits, and the answer is read.
    let terms = pqtlsn_sol_wire::ix::CreateRequest { provers: &listed, ..w.pool_terms(211, &q, DEADLINE_IN) };
    let req = w.create(&terms).unwrap();
    let spec = canned::Spec { suite: canned::Suite::Aes128GcmSha256, ..canned::Spec::new(&http("{\"data\":{\"price\":4}}")) };
    let mut s = canned::session(&w.context_of(req, named.pubkey()), sats, [0x2b; 32], canned::records(&spec, &sats));
    s.statement.core.suite = canned::Suite::Aes128GcmSha256.id();
    w.commit_by(req, &s, &named).unwrap();
    assert_eq!(w.data(&req)[rq::SUITE], rq::SUITE_AES_128_GCM);
    w.release(req, &s).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED, "a pool request under AES-128-GCM");
}

/// docs/DESIGN.md §2, §4 (RELEASED): a released request that nobody opens settles after `OPEN_GRACE` past
/// its release end and pays nobody: no outcome was computed, so both fees and both builders' shares
/// go back to the requester (the seat, which could always have opened, is not paid for silence);
/// nothing opens it after. Before then it does not settle.
#[test]
fn a_released_request_nobody_opens_settles_after_the_open_grace() {
    let mut w = World::new();
    let (req, _) = up_to_release(&mut w, 40, &canned::Spec::new(&http("{\"data\":{\"price\":2}}")));
    let end = w.release_end(&req) + rq::OPEN_GRACE;
    w.warp(end);
    let e = w.settle(req).unwrap_err();
    assert!(e.contains("Custom(13)"), "inside the open grace: {e}");
    w.warp(end + 1);
    let (bp, br, bs, bb) = (w.balance(&w.prover_token), w.balance(&w.requester_token), w.earned(), w.built());
    w.settle(req).unwrap();
    assert_eq!(w.balance(&w.prover_token), bp, "no outcome: no prover fee");
    assert_eq!(w.balance(&w.requester_token) - br, ESCROWED, "no outcome: every fee and share back to the requester");
    assert_eq!(w.earned(), bs, "unopened: the seat is not paid");
    assert_eq!(w.built(), bb, "no fee paid: no builders' share");
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED]), (rq::RELEASED, 1), "settled unopened");
    let e = w.send("open", &[w.ix.open(w.payer.pubkey(), req, &w.data(&req), w.buffer_of(req), OPEN_BUDGET)], &[]).unwrap_err();
    assert!(e.contains("Custom(1)"), "nothing opens a settled request: {e}");
    w.send("close_buffer", &[w.ix.close_buffer_to(req, w.buffer_of(req), w.prover.pubkey())], &[]).unwrap();
    let r = w.requester.insecure_clone();
    w.send("close", &[w.ix.close_request(r.pubkey(), req, &w.data(&req), w.requester_token, w.payer.pubkey()).unwrap()], &[&r]).unwrap();
}

/// docs/DESIGN.md §4 ("An unopened release pays nobody"): the duty to open lands on the seat, and nobody
/// can stop it. A 32 KiB response: the seat's release carries the first `Open`, which leaves it
/// RELEASED. Up to the last slot of the open grace the requester's `CloseRequest`, the prover's
/// `CloseBuffer` and anyone's `Settle` are refused and the buffer stays whole; then the seat's own
/// `Open`s (several transactions) conclude it FULFILLED, and settling pays the seat its fee.
#[test]
fn nobody_stops_the_seat_opening_its_release_to_the_conclusion() {
    let mut w = World::new();
    let spec = canned::Spec::new(&http(&body_of(32 * 1024)));
    let req = w.create_request(77, &price_query());
    let sats = [0x2b; 32];
    let s = canned::session(&w.context(req), sats, [77; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    let me = w.payer.pubkey();
    let both = w.ix.release_and_open(me, req, w.seat, &s.masked(), &s.token, &w.data(&req)).expect("a committed request names its buffer");
    w.send("release+open", &both, &[]).unwrap();
    assert_eq!(w.state(&req), rq::RELEASED, "the release's Open does not conclude 32 KiB");
    let (buffer, records) = (w.buffer_of(req), w.data(&w.buffer_of(req)));
    // The last slot of the grace: nothing anyone sends ends the seat's chance to open.
    w.warp(w.release_end(&req) + rq::OPEN_GRACE);
    let r = w.requester.insecure_clone();
    let close = w.ix.close_request(r.pubkey(), req, &w.data(&req), w.requester_token, w.payer.pubkey()).unwrap();
    let e = w.send("close", &[close], &[&r]).unwrap_err();
    assert!(e.contains("Custom(1)"), "the requester closes nothing unsettled: {e}");
    let p = w.prover.insecure_clone();
    let e = w.send("close_buffer", &[w.ix.close_buffer(req, p.pubkey())], &[&p]).unwrap_err();
    assert!(e.contains("Custom(1)"), "the prover keeps no rent of a buffer its request holds: {e}");
    let e = w.settle(req).unwrap_err();
    assert!(e.contains("Custom(13)"), "inside the open grace nobody settles: {e}");
    assert_eq!((w.state(&req), w.data(&buffer)), (rq::RELEASED, records), "released, its buffer whole");
    // The seat opens the rest (any payer: the program reads nothing of who sends an `Open`).
    let earned = w.earned();
    let n = w.open(req).unwrap();
    assert!(n >= 2, "the rest takes several transactions: {n}");
    assert_eq!(w.state(&req), rq::FULFILLED);
    w.settle(req).unwrap();
    assert_eq!(w.earned() - earned, SEAT_FEE, "opened to its conclusion: the seat is paid");
}

/// docs/DESIGN.md §2 (flow step 9): after `CLOSE_GRACE` past its settlement anyone closes a request, unsigned:
/// the rent still goes to the account that paid it, and what the escrow holds to the requester's
/// token account; another token account, or another rent payer, is refused.
#[test]
fn anyone_closes_a_settled_request_after_the_close_grace() {
    let mut w = World::new();
    let req = w.create_request(91, &price_query());
    w.warp(w.now().0 + DEADLINE_IN + 1);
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
    w.warp(settled + rq::CLOSE_GRACE);
    let by = |w: &mut World, token: Address, to: Address| {
        let ix = w.ix.close_request(stranger.pubkey(), req, &w.data(&req), token, to).unwrap();
        w.send_signed_v0("close_by_anyone", &[ix], &stranger)
    };
    let e = by(&mut w, rt, payer).unwrap_err();
    assert!(e.contains("Custom(13)"), "inside the grace: {e}");
    w.warp(settled + rq::CLOSE_GRACE + 1);
    let strangers_token = token_acct(&mut w.svm, &stranger.pubkey(), 0);
    assert!(by(&mut w, strangers_token, payer).is_err(), "the residue is the requester's");
    assert!(by(&mut w, rt, stranger.pubkey()).is_err(), "the rent is its payer's");
    let template = w.ix.pdas.template(&w.requester.pubkey(), &req);
    let (rent, before, br) = (w.lamports(&req) + w.lamports(&escrow) + w.lamports(&template), w.lamports(&payer), w.balance(&rt));
    by(&mut w, rt, payer).unwrap();
    assert_eq!(w.lamports(&payer), before + rent, "the rent to its payer");
    assert_eq!(w.balance(&rt) - br, 9, "the residue to the requester");
    assert_eq!(w.lamports(&req), 0);
}

/// Review K7: a deadline more than `MAX_DEADLINE_SLOTS` ahead (`u64::MAX`, which no slot
/// passes) is refused, in either mode; a request at the longest deadline, committed and never
/// released, expires at its release end (the deadline) and closes with its buffer.
#[test]
fn a_deadline_past_the_longest_is_refused_so_every_request_settles_and_closes() {
    let mut w = World::new();
    let q = price_query().encode();
    let longest = w.now().0 + rq::MAX_DEADLINE_SLOTS;
    for (nonce, deadline_slot, mode) in [(220u64, u64::MAX, rq::MODE_POOL), (221, longest + 1, rq::MODE_POOL), (222, u64::MAX, rq::MODE_SELF)] {
        let pool = w.pool_terms(nonce, &q, 1);
        let terms = if mode == rq::MODE_SELF {
            pqtlsn_sol_wire::ix::CreateRequest { deadline_slot, mode, prover_fee: 0, engines: rq::ENGINES_ANY, ..pool }
        } else {
            pqtlsn_sol_wire::ix::CreateRequest { deadline_slot, ..pool }
        };
        let e = w.create(&terms).unwrap_err();
        assert!(e.contains("Custom(2)"), "deadline {deadline_slot} in mode {mode}: {e}");
    }
    let req = w.create_request_with(223, &price_query(), rq::MAX_DEADLINE_SLOTS);
    let deadline = u64::from_le_bytes(w.data(&req)[rq::DEADLINE_SLOT..rq::DEADLINE_SLOT + 8].try_into().unwrap());
    assert_eq!(deadline, longest);
    let sats = [0x23; 32];
    let s = canned::session(&w.context(req), sats, [0x23; 32], canned::records(&canned::Spec::new(&http("{\"data\":{\"price\":5}}")), &sats));
    let p = w.prover.insecure_clone();
    w.commit(req, &s).unwrap();
    assert_eq!(w.state(&req), rq::COMMITTED);
    // The release window runs from the seat's commit-by slot, one commit window after the
    // endorsement: long before so far a deadline.
    let end = w.release_end(&req);
    assert_eq!(end, rq::release_end(w.now().0 + pqtlsn_sol_seat::chain::commit_window(s.buffer().len())));
    assert!(end < deadline);
    w.warp(end);
    let e = w.settle(req).unwrap_err();
    assert!(e.contains("Custom(13)"), "inside the release window: {e}");
    w.settle_late(req).unwrap();
    let d = w.data(&req);
    assert_eq!((d[rq::STATE], d[rq::SETTLED]), (rq::EXPIRED, 1));
    w.send("close_buffer", &[w.ix.close_buffer(req, p.pubkey())], &[&p]).unwrap();
    let r = w.requester.insecure_clone();
    w.send("close", &[w.ix.close_request(r.pubkey(), req, &w.data(&req), w.requester_token, w.payer.pubkey()).unwrap()], &[&r]).unwrap();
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
    let e = w.send("close", &[w.ix.close_request(r.pubkey(), req, &w.data(&req), w.requester_token, w.payer.pubkey()).unwrap()], &[&r]).unwrap_err();
    assert!(e.contains("Custom(22)"), "the buffer still open: {e}");
    let (buffer, submitter) = (w.buffer_of(req), w.prover.pubkey());
    let (buffer_rent, before) = (w.lamports(&buffer), w.lamports(&submitter));
    let ixs = w.ix.close_settled(r.pubkey(), req, &w.data(&req), w.requester_token).unwrap();
    assert_eq!(ixs.len(), 2);
    w.send("close_settled", &ixs, &[&r]).unwrap();
    assert_eq!((w.lamports(&req), w.lamports(&buffer)), (0, 0));
    assert_eq!(w.lamports(&submitter), before + buffer_rent, "the buffer's rent to its submitter");
}

/// Devin F-D2: a record of the largest ciphertext a commitment takes (`2^14 + 256` bytes: 16 KiB of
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
        assert_eq!(largest, pqtlsn_wire::records::MAX_PAYLOAD, "the largest record a commitment takes");
        w.commit(req, &s).unwrap();
        w.release(req, &s).unwrap();
        let budget = budget.unwrap_or_else(|| pqtlsn_sol_client::open_budget(rq::SUITE_CHACHA20_POLY1305, n));
        let (mut txs, mut most) = (0, 0u64);
        while w.state(&req) == rq::RELEASED {
            let ix = w.ix.open(w.payer.pubkey(), req, &w.data(&req), w.buffer_of(req), budget);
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

/// Review K8: the client prints a request (`pqtlsn-sol show`) only once it is the
/// program's: owned by it, a request's head, at the request address of the requester and nonce it
/// records. The same bytes owned by another program, or by the program at another address, or cut
/// short, are not.
#[test]
fn the_client_shows_only_a_request_the_program_made() {
    let mut w = World::new();
    let req = happy(&mut w, 225, &canned::Spec::new(&http("{\"data\":{\"price\":7}}")));
    let pdas = w.ix.pdas;
    let a = w.svm.get_account(&req).unwrap();
    assert_eq!(pdas.check_request(&req, &raw(&a.owner), &a.data), Ok(()));
    assert!(pqtlsn_sol_wire::account::answer(&a.data).is_some());
    let system = pqtlsn_sol_client::SYSTEM;
    assert_eq!(pdas.check_request(&req, &system, &a.data), Err("not owned by the program"));
    let elsewhere = [0x42; 32];
    assert_eq!(pdas.check_request(&elsewhere, &raw(&a.owner), &a.data), Err("not at the address of the requester and nonce it records"));
    assert_eq!(pdas.check_request(&req, &raw(&a.owner), &a.data[..rq::HEAD_LEN - 1]), Err("not a request"));
    let mut other = a.data.clone();
    other[rq::NONCE] ^= 1;
    assert_eq!(pdas.check_request(&req, &raw(&a.owner), &other), Err("not at the address of the requester and nonce it records"));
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

/// A pool request with these fees.
fn create_with_fees(w: &mut World, nonce: u64, prover_fee: u64, seat_fee: u64) -> Result<Address, String> {
    let q = price_query().encode();
    let terms = pqtlsn_sol_wire::ix::CreateRequest { prover_fee, seat_fee, ..w.pool_terms(nonce, &q, DEADLINE_IN) };
    w.create(&terms)
}

/// A self request (the requester proves it) with this seat fee.
fn create_self_with_fee(w: &mut World, nonce: u64, seat_fee: u64) -> Result<Address, String> {
    let q = price_query().encode();
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        prover_fee: 0,
        seat_fee,
        mode: rq::MODE_SELF,
        engines: rq::ENGINES_ANY,
        n_requests: 1,
        max_response_records: 0,
        max_response_bytes: 0,
        ..w.pool_terms(nonce, &q, DEADLINE_IN)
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
    /// Nothing committed by the deadline: EXPIRED_UNCOMMITTED.
    Uncommitted,
    /// Committed, never released: EXPIRED_SEAT_SILENT.
    SeatSilent,
}

/// Run `req` (submitted by `submitter`) to `end`, the seat signing with `leaf`, and settle it.
fn conclude(w: &mut World, req: Address, submitter: &Keypair, end: End, leaf: u32) {
    if let End::Uncommitted = end {
        w.warp(w.now().0 + DEADLINE_IN + 1);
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
    ctx.submitter = submitter.pubkey();
    let s = canned::session(&ctx, sats, [leaf as u8; 32], records);
    w.commit_by(req, &s, submitter).unwrap();
    if !matches!(end, End::SeatSilent) {
        w.release(req, &s).unwrap();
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
    let q = price_query().encode();
    let terms = w.pool_terms(920, &q, DEADLINE_IN);
    let r = w.requester.insecure_clone();
    let br = w.balance(&w.requester_token);
    // Another token account of the builders' wallet, at another address.
    let decoy = unique();
    let image = token::associated_account(&DREGG_MINT_MAINNET, &BUILDER, 0);
    w.svm.set_account(decoy, account(&TOKEN_2022, 10_000_000, image.clone())).unwrap();
    let mut ix = w.ix.create_request(w.payer.pubkey(), r.pubkey(), w.requester_token, &[w.seat], &terms);
    // The builders' account is the one before the seats.
    ix.accounts[8].address = decoy;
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
    w.warp(w.now().0 + DEADLINE_IN + 1);
    // The builders' account is the one before the seats.
    ix.accounts[8].address = decoy;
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
    let feeds = [0xfe; 32];
    let so = std::env::var_os("PQTLSN_FEEDS_SO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy/litesvm/pqtlsn_feeds.so"));
    w.svm.add_program_from_file(feeds, so).expect("the feeds program built for LiteSVM");
    let f = FeedsIx { program: feeds, base: w.program, mint: DREGG_MINT_MAINNET };
    let topic = Topic { name: SERVER_NAME.to_vec(), template: template_bytes(), query_index: 0, query: price_query().encode(), max_skew_s: 3_600 };
    let payer = w.payer.pubkey();
    w.send("feeds create_topic", &[f.create_topic(payer, &topic)], &[]).unwrap();
    let t = f.topic(&topic);
    let funder = Keypair::new();
    w.svm.airdrop(&funder.pubkey(), 1_000_000_000).unwrap();
    let funder_token = token_acct(&mut w.svm, &funder.pubkey(), 1_000_000);
    let seat = w.seat;
    let lists = pqtlsn_sol_client::sentry::Lists { seats: vec![seat], ..Default::default() };
    w.send("feeds sponsor", &[f.sponsor(funder.pubkey(), t, funder_token, 1, 10, 5_000, 1, &[seat], &lists, 1_000_000).unwrap()], &[&funder])
        .unwrap();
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
    assert_eq!(l[la::REQUEST..la::REQUEST + 32], req);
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

/// The DREGG mint of the build at `upgrade/pqtlsn_sol_program_other_mint.so` (`SOL_PQTLSN_DREGG_MINT`
/// at its build): the devnet test mint.
const OTHER_MINT: &str = "BZJ9BuNDntUS6Kg5pDkA9y2UDeuHyvMbw7YXsF9QMeBB";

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
    // The upgrade made anyway: nothing pays out or closes, for a client of either build.
    w.svm.add_program_from_file(w.program, &other).unwrap();
    let e = w.settle(fulfilled).unwrap_err();
    assert!(e.contains("InvalidAccountData") || e.contains("Custom("), "{e}");
    let new_build = Ix::new(w.program, pqtlsn_sol_wire::base58_32(OTHER_MINT.as_bytes()), BUILDER);
    let ix = new_build.settle(fulfilled, w.seat, w.prover_token, w.requester_token, w.seat_token);
    assert!(w.send("settle", &[ix], &[]).is_err(), "a client of the new build");
    assert_eq!((w.data(&fulfilled)[rq::SETTLED], w.balance(&escrow)), (0, ESCROWED), "frozen, not paid");
    let r = w.requester.insecure_clone();
    let (payer, rt) = (w.payer.pubkey(), w.requester_token);
    assert!(w.send("close", &[w.ix.close_request(r.pubkey(), fulfilled, &w.data(&fulfilled), rt, payer).unwrap()], &[&r]).is_err(), "nor closed");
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
    let other_owner = pqtlsn_sol_wire::base58_32(OTHER_BUILDER.as_bytes());
    assert_eq!(other_owner, [0xb2; 32]);
    // The client of the build upgraded to.
    let new_build = Ix::new(w.program, DREGG_MINT_MAINNET, other_owner);
    let other = new_build.builder_token();
    assert_eq!(other, pqtlsn_sol_client::associated_token(&other_owner, &DREGG_MINT_MAINNET));
    let image = token::associated_account(&DREGG_MINT_MAINNET, &other_owner, 0);
    w.svm.set_account(other, account(&TOKEN_2022, 10_000_000, image)).unwrap();
    let req = happy(&mut w, 1, &canned::Spec::new(&http(&body_of(300))));
    assert_eq!(new_build.builder_token_of(&w.data(&req)), w.builder_token);
    let before = w.data(&req);

    w.svm.add_program_from_file(w.program, upgrade_so("SOL_PQTLSN_OTHER_BUILDER_SO", "pqtlsn_sol_program_other_builder.so")).unwrap();
    let to = |w: &World, b: Address| w.ix.settle_to(req, w.seat, w.prover_token, w.requester_token, w.seat_token, b);
    let e = w.send("settle", &[to(&w, other)], &[]).unwrap_err();
    assert!(e.contains("Custom(29)"), "the new build's account is not where these shares were escrowed for: {e}");
    let (b0, o0) = (w.built(), w.balance(&other));
    w.send("settle", &[to(&w, new_build.builder_token_of(&before))], &[]).unwrap();
    assert_eq!((w.built() - b0, w.balance(&other) - o0), (BUILDER_ON_PROVER + BUILDER_ON_SEAT, 0));

    // A request funded after the upgrade: the new build's account, which it stores.
    let q = price_query().encode();
    let terms = w.pool_terms(2, &q, DEADLINE_IN);
    let r = w.requester.insecure_clone();
    let ix = w.ix.create_request(w.payer.pubkey(), r.pubkey(), w.requester_token, &[w.seat], &terms);
    assert!(w.send("create_request", &[ix], &[&r]).unwrap_err().contains("Custom(29)"), "the old wallet's account");
    let ix = new_build.create_request(w.payer.pubkey(), r.pubkey(), w.requester_token, &[w.seat], &terms);
    // The builders' account follows the system program; the template buffer and the listed seats
    // come after it.
    assert_eq!(ix.accounts[8].address, other);
    let req2 = w.ix.pdas.request(&r.pubkey(), 2);
    let rent = w.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + template_bytes().len());
    let fits = |ixs: &[Instruction]| {
        w.tx(ixs, &w.payer, &[&r], solana_message::Hash::default())
            .is_ok_and(|tx| wincode::serialized_size(&tx).is_ok_and(|n| n as usize <= LEGACY_MAX))
    };
    for tx in new_build.template_upload(w.payer.pubkey(), r.pubkey(), req2, &template_bytes(), rent, vec![], ix, fits).unwrap() {
        w.send("create_request", &tx, &[&r]).unwrap();
    }
    assert_eq!(new_build.builder_token_of(&w.data(&req2)), other);
}

// ---------------------------------------------------------------------------------------------
// The response check (`rq::CHECK`): FAULTED, and the pool prover's bond.

/// What a pool prover posts with its commitment of a checked request: the seat fee and its
/// builders' share.
const BOND: u64 = SEAT_FEE + BUILDER_ON_SEAT;

impl World {
    /// A pool request under `check`: nothing is posted until a prover's commitment brings the
    /// bond.
    fn create_checked(&mut self, nonce: u64, query: &Query, check: u8, pay: u8) -> Address {
        let q = query.encode();
        let terms = pqtlsn_sol_wire::ix::CreateRequest { check, prover_pay: pay, ..self.pool_terms(nonce, &q, DEADLINE_IN) };
        let req = self.create(&terms).unwrap();
        assert_eq!(rq::bond(&self.data(&req)), Some(if check & rq::CHECK_TAGS != 0 { BOND } else { 0 }));
        assert_eq!(self.balance(&self.ix.pdas.escrow(&req)), ESCROWED);
        req
    }

    /// [`World::commit`] of a checked request: the world's prover's bond moves into the escrow with
    /// it.
    fn commit_bonded(&mut self, req: Address, s: &canned::Session) {
        let (pt, escrow) = (self.prover_token, self.ix.pdas.escrow(&req));
        let (before, held) = (self.balance(&pt), self.balance(&escrow));
        self.commit(req, s).unwrap();
        assert_eq!(before - self.balance(&pt), BOND, "the commitment posts the bond");
        assert_eq!(self.balance(&escrow), held + BOND);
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

/// System-read F3: the seat's endorsement names `R` of the records it saw, and `Commit` takes `R` as
/// the hash of the buffer's records, so a write an RPC endpoint reported and dropped leaves a
/// buffer the program refuses to commit (its endorsement does not verify), rather than one
/// committed, released and opened to a bad tag (under the check FAULTED, the bond forfeited,
/// against a prover whose check passed every record it meant to commit). The missing write, then
/// the same `Commit`, commits and fulfils.
#[test]
fn a_commitment_names_its_records_so_a_dropped_write_is_refused_not_committed() {
    let mut w = World::new();
    let both = rq::CHECK_TAGS | rq::CHECK_CLOSE;
    let mut spec = canned::Spec { close_notify: true, ..canned::Spec::new(&http(&body_of(4000))) };
    spec.record_size = 3000;
    let req = w.create_checked(600, &price_query(), both, rq::PAY_ON_ANSWER);
    let sats = [0x61; 32];
    let s = canned::session(&w.context(req), sats, [0x61; 32], canned::records(&spec, &sats));
    let p = w.prover.insecure_clone();
    let leaf = w.leaf();
    let endorsement = w.endorse(req, &s, seat_key(), leaf);
    let (statement, buf) = (s.statement_bytes(), s.buffer());
    let c = w.commitment(req, &p, &s, &statement, &endorsement, &buf);
    let body = c.body();
    let ws = w.body_writes(&c, &p);
    let bytes = |(off, n): (u32, usize)| &body[off as usize..off as usize + n];
    // A write inside a record: the records without it still tile (only a tag fails), so nothing
    // but `R`, which the seat signed, tells it from the records.
    let dropped = (0..ws.len())
        .find(|&i| {
            let (off, n) = ws[i];
            if (off as usize) < ENDORSEMENT_LEN {
                return false;
            }
            let mut holed = buf.clone();
            let at = off as usize - ENDORSEMENT_LEN;
            holed[at..at + n].fill(0);
            pqtlsn_wire::records::tile(&holed).is_some()
        })
        .expect("a write inside a record");
    let rent = w.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + body.len());
    w.send_paid("create_buffer", &c.create_buffer(rent), &p, &[]).unwrap();
    for (i, &(off, n)) in ws.iter().enumerate() {
        if i != dropped {
            w.send_paid("write", &[c.write(off, bytes((off, n)))], &p, &[]).unwrap();
        }
    }
    let e = w.send("commit", &[c.commit()], &[&p]).unwrap_err();
    assert!(e.contains("Custom(5)"), "a buffer missing a write: refused at the endorsement's signature: {e}");
    assert_eq!(w.state(&req), rq::OPEN, "nothing committed");
    let (off, n) = ws[dropped];
    w.send_paid("write", &[c.write(off, bytes((off, n)))], &p, &[]).unwrap();
    w.send("commit", &[c.commit()], &[&p]).unwrap();
    w.release(req, &s).unwrap();
    w.open(req).unwrap();
    assert_eq!(w.state(&req), rq::FULFILLED);
}

/// Item 1 (response check, `rq::CHECK`): every outcome of a checked pool request, opened from
/// what its prover committed, and what settlement pays. A committed record the prover's commit rule
/// refuses (a bad tag, a fatal alert, padding, a record after `close_notify`, under `CHECK_CLOSE`
/// no `close_notify`) is FAULTED: the prover fee and the bond to the requester, the seat paid for
/// its release, so the requester recovers everything it escrowed. What the server itself sent behind
/// valid tags (a malformed handshake message, records after a `KeyUpdate` the rule does not follow)
/// and a truncation without `CHECK_CLOSE` stay NO_ANSWER, the bond back to the prover; so does every
/// other outcome. A `KeyUpdate` alone in its record is followed on both sides (the check opened its
/// bit): the rest under the next secret is answered; the rest under the old key, a forged update
/// (one byte more in its record) followed by records under the next key, or a padded update, are
/// what the check refused, FAULTED when committed. The rule follows two lone updates at most
/// (`check::MAX_FOLLOWED_KEY_UPDATES`): two are answered; a third, the server moving past it as TLS
/// says, leaves the next record failing under the second update's key, which the check refused
/// (its honest prover commits nothing), so a commitment of it is FAULTED at that record; the server
/// staying on its key after the third is its own STALE_KEY, NO_ANSWER, the honest prover's bond back.
/// Every case under both suites the check reads (`table::Rule::CheckProfile`): ChaCha20-Poly1305 and
/// AES-128-GCM, the session's statement naming the suite its records are under.
#[test]
fn a_checked_request_faults_only_what_the_prover_committed_against_its_check() {
    use pqtlsn_wire::check::{AFTER_CLOSE, ALERT, BAD_TAG, NO_CLOSE, PADDED};
    let mut w = World::new();
    let both = rq::CHECK_TAGS | rq::CHECK_CLOSE;
    let mut spec = canned::Spec::new(&http(&body_of(600)));
    spec.record_size = 200;
    let closed = canned::Spec { close_notify: true, ..spec.clone() };
    use canned::{seal_with as seal, Suite};
    type Records = fn(Suite, &canned::Spec, &canned::Spec, &[u8; 32]) -> Vec<Vec<u8>>;
    let cases: [(&str, u8, Records, u8, u32); 17] = [
        ("honest, through close_notify", both, |_, _, c, s| canned::records(c, s), rq::FULFILLED, 0),
        (
            "a flipped tag bit",
            rq::CHECK_TAGS,
            |_, _, c, s| {
                let mut r = canned::records(c, s);
                let n = r[1].len();
                r[1][n - 1] ^= 0x80;
                r
            },
            rq::FAULTED,
            1 << 8 | BAD_TAG,
        ),
        ("a fatal alert", rq::CHECK_TAGS, |u, _, _, s| vec![seal(u, s, 0, &[2, 40], 21, 0)], rq::FAULTED, ALERT),
        ("a padded record", rq::CHECK_TAGS, |_, p, _, s| canned::records(&canned::Spec { padding: 3, ..p.clone() }, s), rq::FAULTED, PADDED),
        (
            "a record after close_notify",
            rq::CHECK_TAGS,
            |u, _, c, s| {
                let mut r = canned::records(c, s);
                r.push(seal(u, s, r.len() as u64, b"more", 23, 0));
                r
            },
            rq::FAULTED,
            5 << 8 | AFTER_CLOSE,
        ),
        ("no close_notify where one is required", both, |_, p, _, s| canned::records(p, s), rq::FAULTED, 3 << 8 | NO_CLOSE),
        (
            "truncated, no close_notify required",
            rq::CHECK_TAGS,
            |_, p, _, s| {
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
            |u, _, _, s| {
                vec![seal(u, s, 0, &[99, 0, 0, 1, 0], 22, 0), seal(u, s, 1, b"x", 23, 0), seal(u, s, 2, b"y", 23, 0), seal(u, s, 3, &[1, 0], 21, 0)]
            },
            rq::NO_ANSWER,
            0x100 | 4,
        ),
        (
            "a KeyUpdate alone in its record, the rest under the next secret",
            both,
            |u, _, _, s| {
                let body = http("{\"data\":{\"price\":3}}");
                let s1 = next_secret(s);
                vec![
                    seal(u, s, 0, &body[..20], 23, 0),
                    seal(u, s, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, &s1, 0, &body[20..], 23, 0),
                    seal(u, &s1, 1, &[1, 0], 21, 0),
                ]
            },
            rq::FULFILLED,
            0,
        ),
        (
            "a KeyUpdate alone in its record, then records under the old key",
            both,
            |u, _, _, s| {
                let body = http("{\"data\":{\"price\":3}}");
                vec![
                    seal(u, s, 0, &body[..20], 23, 0),
                    seal(u, s, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, s, 2, &body[20..], 23, 0),
                    seal(u, s, 3, &[1, 0], 21, 0),
                ]
            },
            rq::FAULTED,
            2 << 8 | BAD_TAG,
        ),
        (
            "a KeyUpdate and one more byte in its record, the rest under the next secret",
            both,
            |u, _, _, s| {
                let body = http("{\"data\":{\"price\":3}}");
                let s1 = next_secret(s);
                vec![
                    seal(u, s, 0, &body[..20], 23, 0),
                    seal(u, s, 1, &[24, 0, 0, 1, 0, 0x41], 22, 0),
                    seal(u, &s1, 0, &body[20..], 23, 0),
                    seal(u, &s1, 1, &[1, 0], 21, 0),
                ]
            },
            rq::FAULTED,
            2 << 8 | BAD_TAG,
        ),
        (
            "a padded KeyUpdate, the rest under the next secret",
            both,
            |u, _, _, s| {
                let body = http("{\"data\":{\"price\":3}}");
                let s1 = next_secret(s);
                vec![
                    seal(u, s, 0, &body[..20], 23, 0),
                    seal(u, s, 1, &[24, 0, 0, 1, 0], 22, 1),
                    seal(u, &s1, 0, &body[20..], 23, 0),
                    seal(u, &s1, 1, &[1, 0], 21, 0),
                ]
            },
            rq::FAULTED,
            1 << 8 | PADDED,
        ),
        (
            "a ticket and a KeyUpdate in one record, then records under the old key",
            both,
            |u, _, _, s| {
                let body = http("{\"data\":{\"price\":3}}");
                let mut shared = canned::ticket(1);
                shared.extend_from_slice(&[24, 0, 0, 1, 0]);
                vec![
                    seal(u, s, 0, &body[..20], 23, 0),
                    seal(u, s, 1, &shared, 22, 0),
                    seal(u, s, 2, &body[20..], 23, 0),
                    seal(u, s, 3, &[1, 0], 21, 0),
                ]
            },
            rq::NO_ANSWER,
            // `open::fault::STALE_KEY`: the server's, not the prover's.
            0x100 | 8,
        ),
        (
            "two lone KeyUpdates, each followed by records under the next secret",
            both,
            |u, _, _, s| {
                let body = http("{\"data\":{\"price\":3}}");
                let (s1, n) = (next_secret(s), body.len());
                let s2 = next_secret(&s1);
                vec![
                    seal(u, s, 0, &body[..n / 3], 23, 0),
                    seal(u, s, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, &s1, 0, &body[n / 3..2 * n / 3], 23, 0),
                    seal(u, &s1, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, &s2, 0, &body[2 * n / 3..], 23, 0),
                    seal(u, &s2, 1, &[1, 0], 21, 0),
                ]
            },
            rq::FULFILLED,
            0,
        ),
        (
            "three lone KeyUpdates, as TLS: the third is not followed, the record after it fails",
            both,
            |u, _, _, s| {
                let body = http("{\"data\":{\"price\":3}}");
                let (s1, n) = (next_secret(s), body.len());
                let (s2, q) = (next_secret(&s1), n / 4);
                let s3 = next_secret(&s2);
                vec![
                    seal(u, s, 0, &body[..q], 23, 0),
                    seal(u, s, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, &s1, 0, &body[q..2 * q], 23, 0),
                    seal(u, &s1, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, &s2, 0, &body[2 * q..3 * q], 23, 0),
                    seal(u, &s2, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, &s3, 0, &body[3 * q..], 23, 0),
                    seal(u, &s3, 1, &[1, 0], 21, 0),
                ]
            },
            rq::FAULTED,
            6 << 8 | BAD_TAG,
        ),
        (
            "three lone KeyUpdates, the server staying on its key after the third",
            both,
            |u, _, _, s| {
                let body = http("{\"data\":{\"price\":3}}");
                let (s1, n) = (next_secret(s), body.len());
                let (s2, q) = (next_secret(&s1), n / 4);
                vec![
                    seal(u, s, 0, &body[..q], 23, 0),
                    seal(u, s, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, &s1, 0, &body[q..2 * q], 23, 0),
                    seal(u, &s1, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, &s2, 0, &body[2 * q..3 * q], 23, 0),
                    seal(u, &s2, 1, &[24, 0, 0, 1, 0], 22, 0),
                    seal(u, &s2, 2, &body[3 * q..], 23, 0),
                    seal(u, &s2, 3, &[1, 0], 21, 0),
                ]
            },
            rq::NO_ANSWER,
            // `open::fault::STALE_KEY`: the server's, not the prover's.
            0x100 | 8,
        ),
        (
            "a whole 404, paid only on a match",
            both,
            |u, _, _, s| {
                let resp = b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
                canned::records(&canned::Spec { close_notify: true, suite: u, ..canned::Spec::new(resp) }, s)
            },
            rq::UNANSWERED,
            5,
        ),
    ];
    for (k, suite) in [Suite::ChaCha20Poly1305Sha256, Suite::Aes128GcmSha256].into_iter().enumerate() {
        let (spec, closed) = (canned::Spec { suite, ..spec.clone() }, canned::Spec { suite, ..closed.clone() });
        for (i, &(what, check, records, state, code)) in cases.iter().enumerate() {
            let nonce = 400 + 32 * k as u64 + i as u64;
            let pay = if state == rq::UNANSWERED { rq::PAY_ON_MATCH } else { rq::PAY_ON_ANSWER };
            let req = w.create_checked(nonce, &price_query(), check, pay);
            let sats = [0xc0 ^ i as u8; 32];
            let mut s = canned::session(&w.context(req), sats, [nonce as u8; 32], records(suite, &spec, &closed, &sats));
            s.statement.core.suite = suite.id();
            w.commit(req, &s).unwrap();
            assert_eq!(w.data(&req)[rq::SUITE] as u16, suite.id() & 0xff, "{what}: Commit records the statement's suite");
            w.release(req, &s).unwrap();
            w.open(req).unwrap();
            let d = w.data(&req);
            assert_eq!((d[rq::STATE], result_code(&d)), (state, code), "{suite:?}: {what}");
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
            assert_eq!(paid, want, "{suite:?}: {what}");
            if state == rq::FAULTED {
                // The requester paid the seat fee and its share; the bond is exactly that.
                assert_eq!(paid[1], ESCROWED + BOND - SEAT_FEE - BUILDER_ON_SEAT, "{what}: the requester made whole");
            }
        }
    }
}

/// Server `KeyUpdate` on-chain, what following one costs: one checked request answered by each of
/// two streams of the same record lengths, one with a `KeyUpdate` alone in its record and the rest
/// under the next secret, the other with a six-byte ticket in its place and the rest under the same
/// secret. Both are FULFILLED with the same value; the difference in `Open`'s compute units is the
/// update (the next secret, then its key and IV: three HKDF-Expand-Label).
#[test]
fn following_a_server_key_update_on_chain_costs_three_expand_labels() {
    let mut w = World::new();
    let both = rq::CHECK_TAGS | rq::CHECK_CLOSE;
    let body = http("{\"data\":{\"price\":3}}");
    let mut cu = Vec::new();
    for (i, update) in [false, true].into_iter().enumerate() {
        let nonce = 480 + i as u64;
        let req = w.create_checked(nonce, &price_query(), both, rq::PAY_ON_ANSWER);
        let sats = [0x6c ^ i as u8; 32];
        let (middle, rest): (&[u8], [u8; 32]) = if update { (&[24, 0, 0, 1, 0], next_secret(&sats)) } else { (&[4, 0, 0, 1, 0], sats) };
        let from = u64::from(!update) * 2;
        let recs = vec![
            canned::seal(&sats, 0, &body[..20], 23, 0),
            canned::seal(&sats, 1, middle, 22, 0),
            canned::seal(&rest, from, &body[20..], 23, 0),
            canned::seal(&rest, from + 1, &[1, 0], 21, 0),
        ];
        let s = canned::session(&w.context(req), sats, [nonce as u8; 32], recs);
        w.commit(req, &s).unwrap();
        w.release(req, &s).unwrap();
        let before = w.meter.rows.len();
        assert_eq!(w.open(req).unwrap(), 1, "update {update}: one Open");
        let d = w.data(&req);
        assert_eq!((d[rq::STATE], result_code(&d)), (rq::FULFILLED, 0), "update {update}");
        cu.push(w.meter.rows[before..].iter().filter(|r| r.0.starts_with("open")).map(|r| r.1).sum::<u64>());
    }
    println!("KEYUPDATE Open: {} CU without, {} CU with one followed update (+{})", cu[0], cu[1], cu[1] - cu[0]);
    assert!(cu[1] > cu[0], "the update costs something: {cu:?}");
}

/// The bond on the outcomes nobody but the chain's clock reaches: back to whoever posted it, every
/// time (only FAULTED forfeits it); a request nobody committed holds none. A second prover's
/// commitment of a committed request (the race) moves none of its bond.
#[test]
fn the_bond_returns_on_expiry_and_unopened_settlement_and_a_second_commitment_posts_none() {
    let mut w = World::new();
    let both = rq::CHECK_TAGS | rq::CHECK_CLOSE;
    let spec = canned::Spec { close_notify: true, ..canned::Spec::new(&http("{\"data\":{\"price\":5}}")) };

    // Nothing committed by the deadline: no bond was ever posted.
    let req = w.create_checked(500, &price_query(), both, rq::PAY_ON_ANSWER);
    w.warp(w.now().0 + DEADLINE_IN + 1);
    let paid = w.settle_books(req, |w, req| {
        w.settle(req).unwrap();
    });
    assert_eq!((w.state(&req), result_code(&w.data(&req))), (rq::EXPIRED, rq::EXPIRED_UNCOMMITTED));
    assert_eq!(paid, [0, ESCROWED, 0, 0], "uncommitted");

    // Committed, the seat silent.
    let req = w.create_checked(501, &price_query(), both, rq::PAY_ON_ANSWER);
    let sats = [0xd1; 32];
    let s = canned::session(&w.context(req), sats, [1; 32], canned::records(&spec, &sats));
    w.commit_bonded(req, &s);
    let paid = w.settle_books(req, |w, req| {
        w.settle_late(req).unwrap();
    });
    assert_eq!(result_code(&w.data(&req)), rq::EXPIRED_SEAT_SILENT);
    assert_eq!(paid, [BOND, ESCROWED, 0, 0], "the seat silent");

    // Released, opened by nobody within the grace: nobody paid; the bond back to the prover.
    let req = w.create_checked(502, &price_query(), both, rq::PAY_ON_ANSWER);
    let sats = [0xd2; 32];
    let s = canned::session(&w.context(req), sats, [2; 32], canned::records(&spec, &sats));
    w.commit(req, &s).unwrap();
    w.release(req, &s).unwrap();
    let end = w.release_end(&req) + rq::OPEN_GRACE;
    w.warp(end + 1);
    let paid = w.settle_books(req, |w, req| {
        w.settle(req).unwrap();
    });
    assert_eq!(w.state(&req), rq::RELEASED);
    assert_eq!(paid, [BOND, ESCROWED, 0, 0], "released, unopened");

    // The race: the world's prover commits (its bond in); a second prover's whole commitment of
    // its own session, with its own endorsement, is refused, and nothing of its moves.
    let req = w.create_checked(503, &price_query(), both, rq::PAY_ON_ANSWER);
    let sats = [0xd3; 32];
    let s = canned::session(&w.context(req), sats, [3; 32], canned::records(&spec, &sats));
    w.commit_bonded(req, &s);
    let second = Keypair::new();
    w.svm.airdrop(&second.pubkey(), 1_000_000_000).unwrap();
    let second_token = token_acct(&mut w.svm, &second.pubkey(), 10 * BOND);
    let s2 = canned::session(&w.context_of(req, second.pubkey()), [0xd4; 32], [4; 32], canned::records(&spec, &[0xd4; 32]));
    let leaf = w.leaf();
    let endorsement = w.endorse(req, &s2, seat_key(), leaf);
    let (statement, buf) = (s2.statement_bytes(), s2.buffer());
    let c = Commitment {
        bond: Some(commit::Bond { prover_token: second_token, escrow: w.ix.pdas.escrow(&req), mint: DREGG_MINT_MAINNET }),
        ..w.commitment(req, &second, &s2, &statement, &endorsement, &buf)
    };
    let escrow = w.ix.pdas.escrow(&req);
    let e = w.upload(&c, &second).unwrap_err();
    assert!(e.contains("Custom(1)"), "the request is committed: {e}");
    assert_eq!((w.balance(&second_token), w.balance(&escrow)), (10 * BOND, ESCROWED + BOND), "the second prover's bond never moved");
    assert_eq!(w.data(&req)[rq::SUBMITTER..rq::SUBMITTER + 32], w.prover.pubkey());
    // Its upload (head zero: no `Commit` took it) closes at once, its rent back to it.
    let theirs = w.ix.pdas.buffer(&second.pubkey(), &req);
    assert!(w.lamports(&theirs) > 0);
    w.send("close_buffer", &[w.ix.close_buffer_to(req, theirs, second.pubkey())], &[]).unwrap();
    assert_eq!(w.lamports(&theirs), 0);
}

/// The check's policy is fixed at creation and is one the table takes (`policy::request`); a
/// self-proving requester posts no bond, and a FAULTED request of its own pays as NO_ANSWER does:
/// it faults only against itself.
#[test]
fn a_check_is_a_known_policy_and_a_self_proving_requester_faults_against_itself() {
    let mut w = World::new();
    let q = price_query().encode();
    for (check, nonce) in [(rq::CHECK_CLOSE, 600), (4, 601), (0xff, 602)] {
        let e = w.create(&pqtlsn_sol_wire::ix::CreateRequest { check, ..w.pool_terms(nonce, &q, DEADLINE_IN) }).unwrap_err();
        assert!(e.contains("Custom(26)"), "check {check}: {e}");
    }
    // A self-proving request under the check: no bond; a bad tag it commits faults.
    let r = w.requester.insecure_clone();
    let terms = pqtlsn_sol_wire::ix::CreateRequest {
        prover_fee: 0,
        mode: rq::MODE_SELF,
        check: rq::CHECK_TAGS,
        engines: rq::ENGINES_ANY,
        n_requests: 1,
        max_response_records: 0,
        max_response_bytes: 0,
        ..w.pool_terms(603, &q, DEADLINE_IN)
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
    ctx.submitter = r.pubkey();
    let s = canned::session(&ctx, sats, [3; 32], records);
    w.commit_by(req, &s, &r).unwrap();
    w.release(req, &s).unwrap();
    w.open(req).unwrap();
    assert_eq!((w.state(&req), result_code(&w.data(&req))), (rq::FAULTED, pqtlsn_wire::check::BAD_TAG));
    let paid = w.settle_books(req, |w, req| {
        w.settle(req).unwrap();
    });
    assert_eq!(paid, [0, 0, SEAT_FEE, BUILDER_ON_SEAT], "as NO_ANSWER: the seat paid for its release");

    // System-read F5: a split asking the server to update its keys is refused under the check
    // (the server would answer under the next secret, which the check never reads); the same
    // tail without the ask commits.
    const SPLIT_PROVER_TAIL: u8 = pqtlsn_wire::table::Split::ProverTail as u8;
    const SPLIT_PROVER_TAIL_ASK: u8 = pqtlsn_wire::table::Split::ProverTailAsk as u8;
    for (nonce, split, ok) in [(604u64, SPLIT_PROVER_TAIL_ASK, false), (605, SPLIT_PROVER_TAIL, true)] {
        let terms = pqtlsn_sol_wire::ix::CreateRequest {
            prover_fee: 0,
            mode: rq::MODE_SELF,
            shape: rq::SHAPE_PROVER_TAIL,
            check: rq::CHECK_TAGS,
            engines: rq::ENGINES_ANY,
            n_requests: 1,
            max_response_records: 0,
            max_response_bytes: 0,
            ..w.pool_terms(nonce, &q, DEADLINE_IN)
        };
        let req = w.create(&terms).unwrap();
        let sats = [nonce as u8; 32];
        let records = canned::records(&canned::Spec { close_notify: true, ..canned::Spec::new(&http("{\"data\":{\"price\":6}}")) }, &sats);
        let mut ctx = w.context(req);
        ctx.submitter = r.pubkey();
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
        let q = price_query().encode();
        let terms = pqtlsn_sol_wire::ix::CreateRequest { prover_fee, seat_fee, check: rq::CHECK_TAGS, ..w.pool_terms(nonce, &q, DEADLINE_IN) };
        let req = w.create(&terms).unwrap();
        let escrowed = rq::escrow_total(prover_fee, seat_fee).unwrap();
        let bond = seat_fee + rq::builder_share(seat_fee);
        assert_eq!(rq::bond(&w.data(&req)), Some(bond));
        let pt = w.prover_token;
        let p_before = w.balance(&pt);
        // The bond moves with the commitment: an uncommitted request (outcome 3) holds none.
        let bonded = if outcome == 3 { 0 } else { bond };
        if outcome == 3 {
            w.warp(w.now().0 + DEADLINE_IN + 1);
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
            assert_eq!(w.balance(&w.ix.pdas.escrow(&req)), escrowed + bond, "case {i}: the commitment brought the bond");
            w.release(req, &s).unwrap();
            w.open(req).unwrap();
        }
        let paid = w.settle_books(req, |w, req| {
            w.settle(req).unwrap();
        });
        let state = w.state(&req);
        assert_eq!(state, [rq::FULFILLED, rq::FAULTED, rq::NO_ANSWER, rq::EXPIRED][outcome as usize], "case {i}");
        assert_eq!(paid.iter().sum::<u64>(), escrowed + bonded, "case {i}: every unit escrowed and bonded");
        let prover_net = w.balance(&pt) as i128 - p_before as i128;
        let want_net = match state {
            rq::FULFILLED => prover_fee as i128,
            rq::FAULTED => -(bonded as i128),
            _ => 0,
        };
        assert_eq!(prover_net, want_net, "case {i}: the prover's net");
        let requester_gets = paid[1];
        if state == rq::FAULTED {
            assert_eq!(requester_gets, escrowed + bonded - seat_fee - rq::builder_share(seat_fee), "case {i}: whole");
        }
    }
}

/// A malformed handshake message the server sent, behind a valid tag: record 0 of a stream that
/// then ends in `close_notify`.
fn seal_bad_handshake(sats: &[u8; 32]) -> Vec<u8> {
    canned::seal(sats, 0, &[99, 0, 0, 1, 0], 22, 0)
}

/// What a prover's commitment and `pqtlsn-sol request settle --close` send, against the program,
/// as v1 and as legacy transactions. The upload plan ([`pqtlsn_sol_seat::commit::upload`]): the
/// buffer, the endorsement and the response and `Commit` in one transaction when they fit,
/// otherwise in three stages whose middle writes land in any order (here last first); either way the request ends committed to the very
/// response, the seat's release lands and the answer opens. Then the requester's `Settle`,
/// `CloseBuffer` and `CloseRequest` in one transaction: the prover and the seat are paid, and
/// the request and its buffer are gone, their rent returned.
#[test]
fn the_planned_upload_and_the_one_transaction_close_do_what_the_separate_steps_do() {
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
            let (p, statement, buf) = (w.prover.insecure_clone(), s.statement_bytes(), s.buffer());
            let me = p.pubkey();
            let leaf = w.leaf();
            let endorsement = w.endorse(req, &s, seat_key(), leaf);
            let c = w.commitment(req, &p, &s, &statement, &endorsement, &buf);
            let rent = w.svm.minimum_balance_for_rent_exemption(rq::BUFFER_HEAD + endorsement.len() + buf.len());
            let plan = commit::upload(&c, true, rent, |ixs| w.fits(ixs, &p));
            // One transaction for the small response in a v1 transaction; the large one needs all
            // three stages (the buffer and the first bytes, the middle writes, the last bytes with
            // `Commit`) in either kind.
            match (v1, size) {
                (true, 200) => assert_eq!(plan.len(), 1, "{what}: stages"),
                (_, 16_384) => assert_eq!((plan.len(), plan[1].len() > 1), (3, true), "{what}: stages"),
                _ => assert!(plan.len() <= 3, "{what}: stages"),
            }
            for stage in &plan {
                for ixs in stage.iter().rev() {
                    let limit = commit::upload_limit(&w.program, ixs);
                    w.send_asking("upload", ixs, &p, &[], limit).unwrap_or_else(|e| panic!("{what}: {e}"));
                }
            }
            assert_eq!(w.state(&req), rq::COMMITTED, "{what}");
            assert_eq!(w.data(&req)[rq::RESP_COMMIT..rq::RESP_COMMIT + 32], s.resp_commit, "{what}: the commitment is this response's");
            w.release(req, &s).unwrap();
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
    use pqtlsn_sol_client::open_budget_after_release;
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
            let me = w.payer.pubkey();
            let pair = |w: &World, masked: &[u8; 32]| {
                w.ix.release_and_open(me, req, w.seat, masked, &s.token, &w.data(&req)).expect("a committed request names its buffer")
            };
            let both = pair(&w, &s.masked());
            assert!(w.fits(&both, &w.payer), "{what}: the release and an open fit one transaction");
            // Another masked secret with the same token: the release is refused and the open with
            // it, so the request stays committed.
            let mut wrong = s.masked();
            wrong[0] ^= 1;
            assert!(w.send("release+open", &pair(&w, &wrong), &[]).is_err(), "{what}: a wrong release");
            assert_eq!(w.state(&req), rq::COMMITTED, "{what}: nothing of a refused pair landed");
            let cu = w.send("release+open", &both, &[]).unwrap_or_else(|e| panic!("{what}: {e}"));
            let whole = s.buffer().len() <= open_budget_after_release(rq::SUITE_CHACHA20_POLY1305, 1) as usize;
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

/// Item 7 of the waste audit: a request's last `Open` rides with its finish when the budget a
/// simulation fits covers the rest of the response (`finish::pick_open` caps at `finish::work_left`,
/// what `finish::open_finishing` decides by). A 16.5 kB response is
/// more than the seat's release opens with it (`release_and_open`); then, for a self request, the
/// requester's one transaction opens the rest, settles and closes the buffer and the request, and
/// for a pool request the prover's opens the rest, settles and closes its buffer, the requester's
/// close following alone. Each sends one transaction fewer after the commitment than the separate
/// steps, every transaction at the units its simulation used and the margin, and the outcome is
/// the one the separate steps reach.
#[test]
fn the_last_open_rides_with_the_finish_one_transaction_fewer() {
    use pqtlsn_sol_client::finish::work_left;
    let result = |d: &[u8]| {
        (d[rq::STATE], d[rq::RESULT_KIND], d[rq::RESULT_CODE..rq::RESULT_CODE + 4].to_vec(), d[rq::RESULT_VALUE..rq::RESULT_VALUE + 128].to_vec())
    };
    for v1 in [false, true] {
        for pool in [false, true] {
            let what = format!("v1 {v1}, pool {pool}");
            let mut w = World::new();
            w.v1 = v1;
            let spec = canned::Spec::new(&http(&body_of(16_500)));
            let (r, p) = (w.requester.insecure_clone(), if pool { w.prover.insecure_clone() } else { w.requester.insecure_clone() });
            let run = |w: &mut World, nonce: u64, merged: bool| -> (Address, Vec<u8>, usize) {
                let req = if pool { w.create_request(nonce, &price_query()) } else { w.create_self(nonce, &price_query()).unwrap() };
                let sats = [nonce as u8 ^ 0x3a; 32];
                let s = canned::session(&w.context_of(req, p.pubkey()), sats, [nonce as u8; 32], canned::records(&spec, &sats));
                w.commit_by(req, &s, &p).unwrap();
                let from = w.meter.rows.len();
                let seat_payer = w.payer.insecure_clone();
                let both = w.ix.release_and_open(seat_payer.pubkey(), req, w.seat, &s.masked(), &s.token, &w.data(&req)).unwrap();
                w.send_simulated("release+open", &both, &seat_payer, &[]).unwrap();
                assert_eq!(w.state(&req), rq::RELEASED, "{what}: more than the release opens");
                let (d, buffer) = (w.data(&req), w.buffer_of(req));
                // The rest of the response (`work_left`): the budget `pick_open` caps at, which a
                // simulation fits beside the finish.
                let left = work_left(&d, &w.data(&buffer)[rq::BUFFER_RECORDS..]).unwrap();
                let last = w.ix.open(
                    p.pubkey(),
                    req,
                    &d,
                    buffer,
                    if merged { left } else { pqtlsn_sol_client::open_budget(d[rq::SUITE], usize::from(d[rq::N_QUERIES])) },
                );
                // The conclusion, as the client reads it before its transaction closes the request.
                let probe = w.tx_asking(std::slice::from_ref(&last), &p, &[], w.svm.latest_blockhash(), soltx::CU_MAX).unwrap();
                let after = w
                    .svm
                    .simulate_transaction(probe)
                    .unwrap()
                    .post_accounts
                    .into_iter()
                    .find(|(k, _)| raw(k) == req)
                    .map(|(_, a)| solana_account::Account::from(a).data)
                    .unwrap();
                let settle = w.ix.settle(req, w.seat, w.prover_token, w.requester_token, w.seat_token);
                let close = w.ix.close_settled(r.pubkey(), req, &d, w.requester_token).unwrap();
                if !merged && pool {
                    // The prover opens the rest and settles; the requester closes (the buffer too).
                    w.send_simulated("open", &[last], &p, &[]).unwrap();
                    w.send_simulated("settle", &[settle], &p, &[]).unwrap();
                    w.send_simulated("close", &close, &r, &[]).unwrap();
                } else if !merged {
                    w.send_simulated("open", &[last], &p, &[]).unwrap();
                    let mut ixs = vec![settle];
                    ixs.extend(close);
                    w.send_simulated("settle+close", &ixs, &r, &[]).unwrap();
                } else if pool {
                    w.send_simulated("open+settle+close_buffer", &[last, settle, w.ix.close_buffer(req, p.pubkey())], &p, &[]).unwrap();
                    assert!(w.svm.get_account(&buffer).is_none_or(|a| a.lamports == 0), "{what}: the prover's buffer closed");
                    let close = w.ix.close_settled(r.pubkey(), req, &w.data(&req), w.requester_token).unwrap();
                    assert_eq!(close.len(), 1, "{what}: the request's close alone");
                    w.send_simulated("close", &close, &r, &[]).unwrap();
                } else {
                    let mut ixs = vec![last, settle];
                    ixs.extend(close);
                    w.send_simulated("open+settle+close", &ixs, &r, &[]).unwrap();
                }
                assert!(w.svm.get_account(&req).is_none_or(|a| a.lamports == 0), "{what}: the request is closed");
                (req, after, w.meter.rows.len() - from)
            };
            let shown = |w: &World, n: usize| {
                w.meter.rows[w.meter.rows.len() - n..].iter().map(|r| format!("{} {} CU {} B", r.0, r.1, r.2)).collect::<Vec<_>>().join(" | ")
            };
            let (_, merged, txs) = run(&mut w, 600, true);
            let merged_rows = shown(&w, txs);
            let (_, separate, twin) = run(&mut w, 610, false);
            assert_eq!(result(&merged), result(&separate), "{what}: the outcome of the separate steps");
            assert_eq!(merged[rq::STATE], rq::FULFILLED, "{what}");
            assert_eq!((txs, twin), if pool { (3, 4) } else { (2, 3) }, "{what}: transactions after the commitment, merged and separate");
            println!("{what}: merged {merged_rows}; separate {}", shown(&w, twin));
        }
    }
}
