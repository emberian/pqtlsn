//! sol-pqtlsn client: the program's instructions as `solana_instruction::Instruction`s, the PDAs,
//! DREGG Token-2022 account images for local tests, and [`canned`], a complete TLS 1.3 session
//! (records sealed with real ChaCha20-Poly1305 under a known secret, a real statement, real Jorts
//! Everyday80 seat signatures) to drive the program without a live server.

pub mod canned;
pub mod rpc;
pub mod token;

use pqtlsn_sol_wire::account::*;
use pqtlsn_sol_wire::ix;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

pub const SYSTEM: Address = Address::new_from_array([0; 32]);

pub fn token_2022() -> Address {
    Address::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
}

/// `BPFLoaderUpgradeab1e11111111111111111111111`.
pub const UPGRADEABLE_LOADER: Address = Address::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");

/// The upgradeable loader's ProgramData account of `program`, which names its upgrade authority.
pub fn program_data(program: &Address) -> Address {
    Address::find_program_address(&[program.as_ref()], &UPGRADEABLE_LOADER).0
}

/// The DREGG mint: mainnet's address (LiteSVM and local validators place an account of the same
/// shape there), or `SOL_PQTLSN_DREGG_MINT` at run time, which must match the program's build.
pub fn dregg_mint() -> Address {
    std::env::var("SOL_PQTLSN_DREGG_MINT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(Address::from_str_const("XkeTXo1125vz5H9svJpGiw4JvLbN8VmMu9cmMvspump"))
}

fn w(a: Address) -> AccountMeta {
    AccountMeta::new(a, false)
}
fn r(a: Address) -> AccountMeta {
    AccountMeta::new_readonly(a, false)
}
fn ws(a: Address) -> AccountMeta {
    AccountMeta::new(a, true)
}
fn rs(a: Address) -> AccountMeta {
    AccountMeta::new_readonly(a, true)
}

/// The configuration's parameters.
#[derive(Clone, Copy, Debug)]
pub struct ConfigParams {
    pub seats_bps: u16,
    pub burn_bps: u16,
    pub treasury_bps: u16,
    pub opener_reward: u64,
    pub server_fee: u64,
}

/// The program's PDAs.
#[derive(Clone, Copy, Debug)]
pub struct Pdas {
    pub program: Address,
}

impl Pdas {
    pub fn config(&self) -> Address {
        Address::find_program_address(&[CONFIG_SEED], &self.program).0
    }
    pub fn server(&self, server_id: &[u8; 32]) -> Address {
        Address::find_program_address(&[SERVER_SEED, server_id], &self.program).0
    }
    pub fn seat_set(&self, creator: &Address, set_id: u64) -> Address {
        Address::find_program_address(&[SEATS_SEED, creator.as_ref(), &set_id.to_le_bytes()], &self.program).0
    }
    pub fn vault(&self, seat_set: &Address) -> Address {
        Address::find_program_address(&[VAULT_SEED, seat_set.as_ref()], &self.program).0
    }
    pub fn request(&self, requester: &Address, nonce: u64) -> Address {
        Address::find_program_address(&[REQUEST_SEED, requester.as_ref(), &nonce.to_le_bytes()], &self.program).0
    }
    pub fn escrow(&self, request: &Address) -> Address {
        Address::find_program_address(&[ESCROW_SEED, request.as_ref()], &self.program).0
    }
    pub fn slash(&self, challenger: &Address, seat_set: &Address) -> Address {
        Address::find_program_address(&[SLASH_SEED, challenger.as_ref(), seat_set.as_ref()], &self.program).0
    }
}

/// Instruction builders, one per program instruction (account lists as in `pqtlsn_sol_wire::ix`).
pub struct Ix {
    pub pdas: Pdas,
}

impl Ix {
    pub fn new(program: Address) -> Self {
        Self { pdas: Pdas { program } }
    }

    fn ix(&self, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program_id: self.pdas.program, accounts, data }
    }

    /// Configuration data (shared by `InitConfig` and `SetConfig`).
    fn config_data(tag: u8, c: &ConfigParams) -> Vec<u8> {
        let mut d = vec![tag];
        d.extend(c.seats_bps.to_le_bytes());
        d.extend(c.burn_bps.to_le_bytes());
        d.extend(c.treasury_bps.to_le_bytes());
        d.extend(c.opener_reward.to_le_bytes());
        d.extend(c.server_fee.to_le_bytes());
        d
    }

    /// By the program's upgrade authority (the program checks its ProgramData account).
    pub fn init_config(&self, admin: Address, treasury: Address, c: &ConfigParams) -> Instruction {
        let accounts = vec![ws(admin), w(self.pdas.config()), r(treasury), r(dregg_mint()), r(SYSTEM), r(program_data(&self.pdas.program))];
        self.ix(accounts, Self::config_data(ix::INIT_CONFIG, c))
    }

    pub fn set_config(&self, admin: Address, treasury: Address, c: &ConfigParams) -> Instruction {
        self.ix(vec![rs(admin), w(self.pdas.config()), r(treasury), r(dregg_mint())], Self::config_data(ix::SET_CONFIG, c))
    }

    pub fn register_server(
        &self,
        payer: Address,
        payer_token: Address,
        treasury: Address,
        name: &[u8],
        spki_sha256: &[u8; 32],
        server_id: &[u8; 32],
    ) -> Instruction {
        let mut d = vec![ix::REGISTER_SERVER];
        d.extend(spki_sha256);
        d.push(name.len() as u8);
        d.extend(name);
        self.ix(
            vec![
                ws(payer),
                w(self.pdas.server(server_id)),
                r(SYSTEM),
                w(payer_token),
                w(treasury),
                r(dregg_mint()),
                r(token_2022()),
                r(self.pdas.config()),
            ],
            d,
        )
    }

    /// `seats`: `(owner, pk_seed || pk_root, expiry_slot)`.
    pub fn create_seat_set(&self, creator: Address, set_id: u64, genesis: &[u8; 32], t: u8, seats: &[(Address, [u8; 40], u64)]) -> Instruction {
        let set = self.pdas.seat_set(&creator, set_id);
        let mut d = vec![ix::CREATE_SEAT_SET];
        d.extend(set_id.to_le_bytes());
        d.extend(genesis);
        d.push(t);
        d.push(seats.len() as u8);
        for (owner, pk, expiry) in seats {
            d.extend(owner.as_ref());
            d.extend(pk);
            d.extend(expiry.to_le_bytes());
        }
        self.ix(vec![ws(creator), w(set), w(self.pdas.vault(&set)), r(dregg_mint()), r(token_2022()), r(SYSTEM)], d)
    }

    pub fn rotate_seat_root(&self, payer: Address, set: Address, seat: u8, new_pk: &[u8; 40], new_expiry: u64, sig: &[u8]) -> Instruction {
        let mut d = vec![ix::ROTATE_SEAT_ROOT, seat];
        d.extend(new_pk);
        d.extend(new_expiry.to_le_bytes());
        d.extend(sig);
        self.ix(vec![rs(payer), w(set)], d)
    }

    pub fn expire_seat(&self, authority: Address, set: Address, seat: u8) -> Instruction {
        self.ix(vec![rs(authority), w(set)], vec![ix::EXPIRE_SEAT, seat])
    }

    pub fn deposit_stake(&self, owner: Address, set: Address, owner_token: Address, seat: u8, amount: u64) -> Instruction {
        let mut d = vec![ix::DEPOSIT_STAKE, seat];
        d.extend(amount.to_le_bytes());
        self.ix(vec![rs(owner), w(set), w(owner_token), w(self.pdas.vault(&set)), r(dregg_mint()), r(token_2022())], d)
    }

    pub fn withdraw_earned(&self, owner: Address, set: Address, owner_token: Address, seat: u8, amount: u64) -> Instruction {
        let mut d = vec![ix::WITHDRAW_EARNED, seat];
        d.extend(amount.to_le_bytes());
        self.ix(vec![rs(owner), w(set), w(owner_token), w(self.pdas.vault(&set)), r(dregg_mint()), r(token_2022())], d)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_request(
        &self,
        payer: Address,
        requester: Address,
        requester_token: Address,
        server: Address,
        set: Address,
        nonce: u64,
        fee: u64,
        bond: u64,
        deadline_slot: u64,
        require_authenticated: bool,
        template: &[u8; 32],
        url: &[u8],
        claim_window: u64,
        query: &pqtlsn_sol_extract::Query,
    ) -> Instruction {
        let req = self.pdas.request(&requester, nonce);
        let mut d = vec![ix::CREATE_REQUEST];
        d.extend(nonce.to_le_bytes());
        d.extend(fee.to_le_bytes());
        d.extend(bond.to_le_bytes());
        d.extend(deadline_slot.to_le_bytes());
        d.push(u8::from(require_authenticated));
        d.extend(template);
        d.extend((url.len() as u16).to_le_bytes());
        d.extend(url);
        d.extend(claim_window.to_le_bytes());
        d.extend(query.encode());
        self.ix(
            vec![
                ws(payer),
                rs(requester),
                w(req),
                w(self.pdas.escrow(&req)),
                r(server),
                r(set),
                w(requester_token),
                r(dregg_mint()),
                r(token_2022()),
                r(SYSTEM),
            ],
            d,
        )
    }

    pub fn claim(&self, prover: Address, req: Address, prover_token: Address) -> Instruction {
        self.ix(vec![rs(prover), w(req), w(prover_token), w(self.pdas.escrow(&req)), r(dregg_mint()), r(token_2022())], vec![ix::CLAIM])
    }

    pub fn commit(
        &self,
        submitter: Address,
        req: Address,
        set: Address,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        resp_commit: &[u8; 32],
        n_records: u32,
    ) -> Instruction {
        let mut d = vec![0u8; ix::COMMIT_LEN];
        let n = ix::commit(&mut d, statement, resp_commit, n_records).expect("buffer is COMMIT_LEN");
        d.truncate(n);
        let slot_hashes = Address::new_from_array(pqtlsn_sol_wire::slots::ID);
        self.ix(vec![rs(submitter), w(req), r(set), r(slot_hashes)], d)
    }

    pub fn attest(&self, payer: Address, req: Address, set: Address, seat: u8, sig: &[u8; 868]) -> Instruction {
        let mut d = vec![0u8; ix::ATTEST_LEN];
        let n = ix::attest(&mut d, seat, sig).expect("buffer is ATTEST_LEN");
        d.truncate(n);
        self.ix(vec![rs(payer), w(req), w(set)], d)
    }

    pub fn reveal(&self, opener: Address, req: Address, sats: &[u8; 32]) -> Instruction {
        let mut d = vec![0u8; 33];
        let n = ix::reveal(&mut d, sats).expect("33 bytes");
        d.truncate(n);
        self.ix(vec![rs(opener), w(req)], d)
    }

    pub fn stream(&self, opener: Address, req: Address, begin: Option<(&[u8; 5], &[u8; 16])>, ct: &[u8]) -> Instruction {
        let mut d = vec![0u8; 2 + 21 + ct.len()];
        let n = ix::stream(&mut d, begin, ct).expect("sized");
        d.truncate(n);
        self.ix(vec![rs(opener), w(req)], d)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settle(
        &self,
        req: Address,
        set: Address,
        prover_token: Address,
        requester_token: Address,
        opener_token: Address,
        treasury: Address,
    ) -> Instruction {
        self.ix(
            vec![
                w(req),
                w(self.pdas.escrow(&req)),
                w(set),
                w(self.pdas.vault(&set)),
                w(prover_token),
                w(requester_token),
                w(opener_token),
                w(treasury),
                w(dregg_mint()),
                r(token_2022()),
                r(self.pdas.config()),
            ],
            vec![ix::SETTLE],
        )
    }

    pub fn close_request(&self, requester: Address, req: Address) -> Instruction {
        self.ix(vec![ws(requester), w(req), w(self.pdas.escrow(&req)), r(token_2022())], vec![ix::CLOSE_REQUEST])
    }

    pub fn slash_stage(&self, challenger: Address, set: Address, seat: u8, digest: &[u8; 32], sig: &[u8; 868]) -> Instruction {
        let mut d = vec![ix::SLASH_STAGE, seat];
        d.extend(digest);
        d.extend(sig);
        self.ix(vec![ws(challenger), w(self.pdas.slash(&challenger, &set)), r(set), r(SYSTEM)], d)
    }

    pub fn slash_finish(&self, challenger: Address, set: Address, challenger_token: Address, digest: &[u8; 32], sig: &[u8; 868]) -> Instruction {
        let mut d = vec![ix::SLASH_FINISH];
        d.extend(digest);
        d.extend(sig);
        self.ix(
            vec![
                ws(challenger),
                w(self.pdas.slash(&challenger, &set)),
                w(set),
                w(self.pdas.vault(&set)),
                w(challenger_token),
                r(dregg_mint()),
                r(token_2022()),
            ],
            d,
        )
    }
}

/// Split one protected record (`header || ciphertext || tag`) into [`Ix::stream`] payloads of at
/// most `max_ct` ciphertext bytes (rounded down to whole 64-byte chunks): `(begin, ciphertext)`.
pub fn stream_pieces(record: &[u8], max_ct: usize) -> Vec<(Option<([u8; 5], [u8; 16])>, Vec<u8>)> {
    let (header, ct, tag) = pqtlsn_sol_wire::records::split(record).expect("a protected record");
    let first_max = (max_ct.saturating_sub(21) / 64).max(1) * 64;
    let rest_max = (max_ct / 64).max(1) * 64;
    let mut out = Vec::new();
    let take = first_max.min(ct.len());
    out.push((Some((header, tag)), ct[..take].to_vec()));
    let mut at = take;
    while at < ct.len() {
        let take = rest_max.min(ct.len() - at);
        out.push((None, ct[at..at + take].to_vec()));
        at += take;
    }
    out
}
