//! The instructions. Layouts: `pqtlsn_sol_wire::{account, ix}`; the request account's tail past
//! `account::request::HEAD_LEN` is [`tail`].

use crate::chain::{self, SolKeccak, SolSha};
use crate::open::{OpenState, Outcome, Progress, StreamError};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::CreateAccount;
use pqtlsn_sol_extract::Query;
use pqtlsn_sol_wire::account::{config, request as rq, seats as st, server as sv, *};
use pqtlsn_sol_wire::statement::{Release, Statement, ENGINE_ASYMMETRIC_SHARED, ENGINE_AUTHENTICATED_SHARED, STATEMENT_LEN};
use pqtlsn_sol_wire::{digest, ix, jorts};

const BAD: ProgramError = ProgramError::InvalidInstructionData;
const STATE: ProgramError = ProgramError::InvalidAccountData;
const SIGNER: ProgramError = ProgramError::MissingRequiredSignature;

/// Custom error codes (`ProgramError::Custom`).
pub mod err {
    pub const WRONG_STATE: u32 = 1;
    pub const DEADLINE: u32 = 2;
    pub const STATEMENT: u32 = 3;
    pub const ENGINE: u32 = 4;
    pub const SIGNATURE: u32 = 5;
    pub const LEAF_USED: u32 = 6;
    pub const ALREADY_ATTESTED: u32 = 7;
    pub const QUORUM: u32 = 8;
    pub const SATS: u32 = 9;
    pub const OPENER: u32 = 10;
    pub const STREAM: u32 = 11;
    pub const QUERY: u32 = 12;
    pub const TOO_EARLY: u32 = 13;
    pub const STALE: u32 = 14;
    pub const SLASH: u32 = 15;
    pub const FUNDS: u32 = 16;
    pub const CONFIG: u32 = 17;
    pub const WINDOW: u32 = 18;
    pub const SEAT_EXPIRED: u32 = 19;
    /// The statement's slot is not in `SlotHashes` with its hash, or is outside the claim window.
    pub const SLOT: u32 = 20;
}

fn e(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

/// The TLS suite the program opens: `TLS_CHACHA20_POLY1305_SHA256`.
pub const SUITE_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
/// Statement time against the clock at commit, seconds.
pub const STATEMENT_SKEW: i64 = 300;
/// Slots after which a silent opener may be replaced by a new `Reveal`.
pub const OPENER_TIMEOUT_SLOTS: u64 = 64;

/// The request account's tail.
pub mod tail {
    use super::*;
    pub const QUERY: usize = rq::HEAD_LEN;
    pub const QUERY_SPACE: usize = (core::mem::size_of::<Query>() + 7) & !7;
    pub const OPENER: usize = QUERY + QUERY_SPACE; // 32
    pub const LAST_SLOT: usize = OPENER + 32; // u64
    pub const CLAIM_UNIX: usize = LAST_SLOT + 8; // i64
    pub const OPEN: usize = CLAIM_UNIX + 8;
    pub const LEN: usize = OPEN + core::mem::size_of::<OpenState>();
    const _: () = assert!(QUERY % 8 == 0 && OPEN % 8 == 0 && core::mem::align_of::<OpenState>() <= 8);
}

// ---------------------------------------------------------------------------------------------
// Bytes.

fn arr<const N: usize>(d: &[u8], at: usize) -> Result<[u8; N], ProgramError> {
    d.get(at..at + N).and_then(|s| s.try_into().ok()).ok_or(STATE)
}
fn rd_u64(d: &[u8], at: usize) -> Result<u64, ProgramError> {
    arr::<8>(d, at).map(u64::from_le_bytes)
}
fn rd_u32(d: &[u8], at: usize) -> Result<u32, ProgramError> {
    arr::<4>(d, at).map(u32::from_le_bytes)
}
fn wr(d: &mut [u8], at: usize, b: &[u8]) -> ProgramResult {
    d.get_mut(at..at + b.len()).ok_or(STATE)?.copy_from_slice(b);
    Ok(())
}
fn ix_arr<const N: usize>(d: &[u8], at: usize) -> Result<[u8; N], ProgramError> {
    d.get(at..at + N).and_then(|s| s.try_into().ok()).ok_or(BAD)
}

/// A `repr(C)` all-integer value in place. Every type passed here has every bit pattern valid.
fn pod_mut<T>(d: &mut [u8]) -> Result<&mut T, ProgramError> {
    if d.len() < core::mem::size_of::<T>() || d.as_ptr() as usize % core::mem::align_of::<T>() != 0 {
        return Err(STATE);
    }
    // SAFETY: length and alignment checked; `T` is plain old data (integers and integer arrays).
    Ok(unsafe { &mut *d.as_mut_ptr().cast::<T>() })
}

fn pod_ref<T>(d: &[u8]) -> Result<&T, ProgramError> {
    if d.len() < core::mem::size_of::<T>() || d.as_ptr() as usize % core::mem::align_of::<T>() != 0 {
        return Err(STATE);
    }
    // SAFETY: as for `pod_mut`.
    Ok(unsafe { &*d.as_ptr().cast::<T>() })
}

fn check(a: &AccountView, id: &Address, len: usize, magic: &[u8; 8]) -> ProgramResult {
    if !a.owned_by(id) || a.data_len() != len || a.try_borrow()?[..8] != *magic {
        return Err(STATE);
    }
    Ok(())
}

fn signer(a: &AccountView) -> ProgramResult {
    if a.is_signer() {
        Ok(())
    } else {
        Err(SIGNER)
    }
}

/// Create the PDA `target` of `seeds || [bump]`, owned by `owner`, with `len` bytes; returns the bump.
fn create_pda(id: &Address, payer: &AccountView, target: &AccountView, seeds: &[&[u8]], len: usize, owner: &Address) -> Result<u8, ProgramError> {
    signer(payer)?;
    let (addr, bump) = Address::find_program_address(seeds, id);
    if target.address() != &addr || !target.owned_by(&pinocchio_system::ID) || target.data_len() != 0 {
        return Err(ProgramError::InvalidSeeds);
    }
    let b = [bump];
    let mut s: [Seed; 5] = [Seed::from(&b), Seed::from(&b), Seed::from(&b), Seed::from(&b), Seed::from(&b)];
    if seeds.len() > 4 {
        return Err(BAD);
    }
    for (i, x) in seeds.iter().enumerate() {
        s[i] = Seed::from(*x);
    }
    s[seeds.len()] = Seed::from(&b);
    CreateAccount::with_minimum_balance(payer, target, len as u64, owner, None)?.invoke_signed(&[Signer::from(&s[..seeds.len() + 1])])?;
    Ok(bump)
}

// ---------------------------------------------------------------------------------------------
// Dispatch.

pub fn process(id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (&op, d) = data.split_first().ok_or(BAD)?;
    match op {
        ix::INIT_CONFIG => init_config(id, accounts, d),
        ix::SET_CONFIG => set_config(id, accounts, d),
        ix::REGISTER_SERVER => register_server(id, accounts, d),
        ix::CREATE_SEAT_SET => create_seat_set(id, accounts, d),
        ix::ROTATE_SEAT_ROOT => rotate_seat_root(id, accounts, d),
        ix::DEPOSIT_STAKE => deposit_stake(id, accounts, d),
        ix::CREATE_REQUEST => create_request(id, accounts, d),
        ix::CLAIM => claim(id, accounts, d),
        ix::COMMIT => commit(id, accounts, d),
        ix::ATTEST => attest(id, accounts, d),
        ix::REVEAL => reveal(id, accounts, d),
        ix::STREAM => stream(id, accounts, d),
        ix::SETTLE => settle(id, accounts, d),
        ix::CLOSE_REQUEST => close_request(id, accounts, d),
        ix::SLASH_STAGE => slash_stage(id, accounts, d),
        ix::SLASH_FINISH => slash_finish(id, accounts, d),
        ix::WITHDRAW_EARNED => withdraw_earned(id, accounts, d),
        ix::EXPIRE_SEAT => expire_seat(id, accounts, d),
        _ => Err(BAD),
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration, servers, seat sets.

/// The configuration data: `seats_bps u16, burn_bps u16, treasury_bps u16, opener_reward u64,
/// server_fee u64`.
struct Cfg {
    seats: u16,
    burn: u16,
    treasury: u16,
    opener_reward: u64,
    server_fee: u64,
}

fn parse_cfg(d: &[u8]) -> Result<Cfg, ProgramError> {
    if d.len() != 22 {
        return Err(BAD);
    }
    let u16_at = |i: usize| u16::from_le_bytes([d[i], d[i + 1]]);
    let c = Cfg {
        seats: u16_at(0),
        burn: u16_at(2),
        treasury: u16_at(4),
        opener_reward: u64::from_le_bytes(ix_arr(d, 6)?),
        server_fee: u64::from_le_bytes(ix_arr(d, 14)?),
    };
    if u32::from(c.burn) + u32::from(c.treasury) > u32::from(config::MAX_BURN_PLUS_TREASURY_BPS)
        || u32::from(c.seats) + u32::from(c.burn) + u32::from(c.treasury) > 10_000
    {
        return Err(e(err::CONFIG));
    }
    Ok(c)
}

fn write_cfg(c: &mut [u8], cfg: &Cfg, treasury: &AccountView) -> ProgramResult {
    wr(c, config::SEATS_BPS, &cfg.seats.to_le_bytes())?;
    wr(c, config::BURN_BPS, &cfg.burn.to_le_bytes())?;
    wr(c, config::TREASURY_BPS, &cfg.treasury.to_le_bytes())?;
    wr(c, config::TREASURY, treasury.address().as_ref())?;
    wr(c, config::OPENER_REWARD, &cfg.opener_reward.to_le_bytes())?;
    wr(c, config::SERVER_FEE, &cfg.server_fee.to_le_bytes())
}

/// The treasury must be a DREGG token account (of any owner).
fn check_treasury(treasury: &AccountView, mint: &AccountView) -> ProgramResult {
    chain::dregg_decimals(mint)?;
    if !treasury.owned_by(&chain::TOKEN_2022)
        || treasury.data_len() < chain::TOKEN_ACCOUNT_LEN
        || treasury.try_borrow()?[..32] != *chain::DREGG_MINT.as_array()
    {
        return Err(STATE);
    }
    Ok(())
}

/// `BPFLoaderUpgradeab1e11111111111111111111111`, the loader that deploys this program.
const UPGRADEABLE_LOADER: Address = Address::new_from_array([
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
]);

/// `admin` signs and is this program's upgrade authority: `program_data` is the upgradeable
/// loader's ProgramData account of this program (its address derived from the program id, so no
/// other account can stand in) and names `admin` (`ProgramData { slot, upgrade_authority:
/// Some(admin) }`: tag `3u32`, slot `u64`, option byte, key). Whoever may replace the code is
/// whoever may configure it; the first caller is nobody in particular, and a program made
/// immutable (no authority) cannot be configured.
fn check_upgrade_authority(id: &Address, admin: &AccountView, program_data: &AccountView) -> ProgramResult {
    signer(admin)?;
    let (addr, _) = Address::find_program_address(&[id.as_ref()], &UPGRADEABLE_LOADER);
    if program_data.address() != &addr || !program_data.owned_by(&UPGRADEABLE_LOADER) {
        return Err(e(err::CONFIG));
    }
    let d = program_data.try_borrow()?;
    if d.get(..4) != Some(&3u32.to_le_bytes()[..]) || d.get(12) != Some(&1) || d.get(13..45) != Some(admin.address().as_ref()) {
        return Err(SIGNER);
    }
    Ok(())
}

fn init_config(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [admin, cfg, treasury, mint, _system, program_data] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    check_upgrade_authority(id, admin, program_data)?;
    let c = parse_cfg(d)?;
    check_treasury(treasury, mint)?;
    let bump = create_pda(id, admin, cfg, &[CONFIG_SEED], config::LEN, id)?;
    let mut b = cfg.try_borrow_mut()?;
    b[..8].copy_from_slice(&config::MAGIC);
    b[config::ADMIN..config::ADMIN + 32].copy_from_slice(admin.address().as_ref());
    b[config::BUMP] = bump;
    write_cfg(&mut b, &c, treasury)
}

fn set_config(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [admin, cfg, treasury, mint] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(admin)?;
    check(cfg, id, config::LEN, &config::MAGIC)?;
    let c = parse_cfg(d)?;
    check_treasury(treasury, mint)?;
    let mut b = cfg.try_borrow_mut()?;
    if b[config::ADMIN..config::ADMIN + 32] != *admin.address().as_array() {
        return Err(SIGNER);
    }
    write_cfg(&mut b, &c, treasury)
}

fn check_config_treasury(id: &Address, cfg: &AccountView, treasury: &AccountView) -> ProgramResult {
    check(cfg, id, config::LEN, &config::MAGIC)?;
    if cfg.try_borrow()?[config::TREASURY..config::TREASURY + 32] != *treasury.address().as_array() {
        return Err(STATE);
    }
    Ok(())
}

fn register_server(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, server, _system, payer_token, treasury, mint, token, cfg] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_config_treasury(id, cfg, treasury)?;
    let spki: [u8; 32] = ix_arr(d, 0)?;
    let n = usize::from(*d.get(32).ok_or(BAD)?);
    let name = d.get(33..33 + n).ok_or(BAD)?;
    if d.len() != 33 + n || n == 0 {
        return Err(BAD);
    }
    let fee = rd_u64(&cfg.try_borrow()?, config::SERVER_FEE)?;
    let dec = chain::dregg_decimals(mint)?;
    chain::transfer(token, payer_token, mint, treasury, payer, fee, dec, &[])?;
    let sid = digest::server_id(&SolKeccak, name, &spki).ok_or(BAD)?;
    let bump = create_pda(id, payer, server, &[SERVER_SEED, &sid], sv::LEN, id)?;
    let mut s = server.try_borrow_mut()?;
    s[..8].copy_from_slice(&sv::MAGIC);
    s[sv::SERVER_ID..sv::SERVER_ID + 32].copy_from_slice(&sid);
    s[sv::SPKI_SHA256..sv::SPKI_SHA256 + 32].copy_from_slice(&spki);
    s[sv::NAME_LEN] = n as u8;
    s[sv::NAME..sv::NAME + n].copy_from_slice(name);
    s[sv::BUMP] = bump;
    Ok(())
}

fn create_seat_set(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [creator, set, vault, mint, token, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    let set_id = ix_arr::<8>(d, 0)?;
    let genesis: [u8; 32] = ix_arr(d, 8)?;
    let t = *d.get(40).ok_or(BAD)?;
    let n = *d.get(41).ok_or(BAD)?;
    if n == 0 || usize::from(n) > st::MAX || t == 0 || t > n || d.len() != 42 + 80 * usize::from(n) {
        return Err(BAD);
    }
    chain::dregg_decimals(mint)?;
    let bump = create_pda(id, creator, set, &[SEATS_SEED, creator.address().as_ref(), &set_id], st::LEN, id)?;
    let vault_bump = create_pda(id, creator, vault, &[VAULT_SEED, set.address().as_ref()], chain::TOKEN_ACCOUNT_LEN, &chain::TOKEN_2022)?;
    chain::init_token_account(token, vault, mint, set.address())?;
    let set_addr = Address::new_from_array(*set.address().as_array());
    let mut s = set.try_borrow_mut()?;
    s[..8].copy_from_slice(&st::MAGIC);
    s[st::CREATOR..st::CREATOR + 32].copy_from_slice(creator.address().as_ref());
    s[st::SET_ID..st::SET_ID + 8].copy_from_slice(&set_id);
    s[st::GENESIS..st::GENESIS + 32].copy_from_slice(&genesis);
    s[st::N] = n;
    s[st::T] = t;
    s[st::BUMP] = bump;
    s[st::VAULT_BUMP] = vault_bump;
    let (slot, _) = chain::clock()?;
    for k in 0..usize::from(n) {
        let src = &d[42 + 80 * k..42 + 80 * (k + 1)];
        let at = st::seat(k);
        let expiry = u64::from_le_bytes(ix_arr(src, 72)?);
        if expiry <= slot {
            return Err(BAD);
        }
        s[at + st::OWNER..at + st::OWNER + 32].copy_from_slice(&src[..32]);
        s[at + st::PK_SEED..at + st::PK_SEED + 20].copy_from_slice(&src[32..52]);
        s[at + st::PK_ROOT..at + st::PK_ROOT + 20].copy_from_slice(&src[52..72]);
        s[at + st::EXPIRY..at + st::EXPIRY + 8].copy_from_slice(&src[72..80]);
        seat_event(event::REGISTER, &set_addr, &s, k)?;
    }
    Ok(())
}

/// Log the seat's current key and expiry: the seat set's audit trail.
fn seat_event(kind: u8, set: &Address, s: &[u8], k: usize) -> ProgramResult {
    let at = st::seat(k);
    let rec = [kind, k as u8];
    let epoch = arr::<4>(s, at + st::EPOCH)?;
    let pk = arr::<40>(s, at + st::PK_SEED)?;
    let expiry = arr::<8>(s, at + st::EXPIRY)?;
    let parts: [&[u8]; 6] = [event::TAG, &rec, set.as_ref(), &epoch, &pk, &expiry];
    chain::log_data(&parts);
    Ok(())
}

fn seat_live(s: &[u8], k: usize, slot: u64) -> ProgramResult {
    if slot > rd_u64(s, st::seat(k) + st::EXPIRY)? {
        return Err(e(err::SEAT_EXPIRED));
    }
    Ok(())
}

fn expire_seat(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [authority, set] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(authority)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    let k = usize::from(*d.first().ok_or(BAD)?);
    let (slot, _) = chain::clock()?;
    let set_addr = Address::new_from_array(*set.address().as_array());
    let mut s = set.try_borrow_mut()?;
    if k >= usize::from(s[st::N]) || d.len() != 1 {
        return Err(BAD);
    }
    let at = st::seat(k);
    let who = authority.address().as_array();
    if s[at + st::OWNER..at + st::OWNER + 32] != *who && s[st::CREATOR..st::CREATOR + 32] != *who {
        return Err(SIGNER);
    }
    let expiry = rd_u64(&s, at + st::EXPIRY)?.min(slot);
    wr(&mut s, at + st::EXPIRY, &expiry.to_le_bytes())?;
    seat_event(event::EXPIRE, &set_addr, &s, k)
}

fn seat_pk(s: &[u8], k: usize) -> Result<[u8; jorts::PK_LEN], ProgramError> {
    let at = st::seat(k);
    arr(s, at + st::PK_SEED)
}

/// Verify `sig` by seat `k` over `msg`; returns the leaf.
fn verify_seat(s: &[u8], k: usize, msg: &[u8; 32], sig: &[u8]) -> Result<u32, ProgramError> {
    let pk = seat_pk(s, k)?;
    let sig: &[u8; jorts::SIG_LEN] = sig.try_into().map_err(|_| BAD)?;
    jorts::verify(&SolKeccak, &pk, msg, sig).ok_or(e(err::SIGNATURE))
}

fn rotate_seat_root(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, set] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    let k = usize::from(*d.first().ok_or(BAD)?);
    let seed: [u8; 20] = ix_arr(d, 1)?;
    let root: [u8; 20] = ix_arr(d, 21)?;
    let new_expiry = u64::from_le_bytes(ix_arr(d, 41)?);
    let sig = d.get(49..).ok_or(BAD)?;
    let (slot, _) = chain::clock()?;
    if new_expiry <= slot {
        return Err(BAD);
    }
    let set_addr = *set.address().as_array();
    let mut s = set.try_borrow_mut()?;
    if k >= usize::from(s[st::N]) {
        return Err(BAD);
    }
    let at = st::seat(k);
    let epoch = rd_u32(&s, at + st::EPOCH)?;
    seat_live(&s, k, slot)?;
    let rotation =
        ix::Rotation { program_id: *id.as_array(), seat_set: set_addr, seat: k as u8, epoch, new_pk_seed: seed, new_pk_root: root, new_expiry };
    let msg = rotation.digest(&SolKeccak);
    verify_seat(&s, k, &msg, sig)?;
    wr(&mut s, at + st::PK_SEED, &seed)?;
    wr(&mut s, at + st::PK_ROOT, &root)?;
    wr(&mut s, at + st::EPOCH, &epoch.wrapping_add(1).to_le_bytes())?;
    wr(&mut s, at + st::EXPIRY, &new_expiry.to_le_bytes())?;
    wr(&mut s, at + st::LEAVES, &[0u8; 128])?;
    seat_event(event::ROTATE, &Address::new_from_array(set_addr), &s, k)
}

fn seat_set_signer<'a>(s: &[u8], bump: &'a [u8; 1], creator: &'a [u8; 32], set_id: &'a [u8; 8]) -> [Seed<'a>; 4] {
    let _ = s;
    [Seed::from(SEATS_SEED), Seed::from(creator), Seed::from(set_id), Seed::from(bump)]
}

fn deposit_stake(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [owner, set, owner_token, vault, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(owner)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    let k = usize::from(*d.first().ok_or(BAD)?);
    let amount = u64::from_le_bytes(ix_arr(d, 1)?);
    let dec = chain::dregg_decimals(mint)?;
    check_vault(id, set, vault)?;
    {
        let s = set.try_borrow()?;
        if k >= usize::from(s[st::N]) || s[st::seat(k) + st::OWNER..st::seat(k) + st::OWNER + 32] != *owner.address().as_array() {
            return Err(SIGNER);
        }
    }
    chain::transfer(token, owner_token, mint, vault, owner, amount, dec, &[])?;
    let mut s = set.try_borrow_mut()?;
    let at = st::seat(k) + st::STAKE;
    let stake = rd_u64(&s, at)?.checked_add(amount).ok_or(ProgramError::ArithmeticOverflow)?;
    wr(&mut s, at, &stake.to_le_bytes())
}

fn check_vault(id: &Address, set: &AccountView, vault: &AccountView) -> ProgramResult {
    let s = set.try_borrow()?;
    let addr = Address::create_program_address(&[VAULT_SEED, set.address().as_ref(), &[s[st::VAULT_BUMP]]], id).map_err(|_| STATE)?;
    if vault.address() != &addr {
        return Err(STATE);
    }
    Ok(())
}

/// Pay `amount` from the seat set's vault to `to`.
fn pay_from_vault(
    set: &AccountView,
    vault: &AccountView,
    mint: &AccountView,
    to: &AccountView,
    token: &AccountView,
    amount: u64,
    dec: u8,
) -> ProgramResult {
    let (creator, set_id, bump) = {
        let s = set.try_borrow()?;
        (arr::<32>(&s, st::CREATOR)?, arr::<8>(&s, st::SET_ID)?, [s[st::BUMP]])
    };
    let seeds = seat_set_signer(&[], &bump, &creator, &set_id);
    chain::transfer(token, vault, mint, to, set, amount, dec, &[Signer::from(&seeds)])
}

fn withdraw_earned(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [owner, set, owner_token, vault, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(owner)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    check_vault(id, set, vault)?;
    let k = usize::from(*d.first().ok_or(BAD)?);
    let amount = u64::from_le_bytes(ix_arr(d, 1)?);
    let dec = chain::dregg_decimals(mint)?;
    {
        let mut s = set.try_borrow_mut()?;
        let at = st::seat(k);
        if k >= usize::from(s[st::N]) || s[at + st::OWNER..at + st::OWNER + 32] != *owner.address().as_array() {
            return Err(SIGNER);
        }
        let earned = rd_u64(&s, at + st::EARNED)?.checked_sub(amount).ok_or(e(err::FUNDS))?;
        wr(&mut s, at + st::EARNED, &earned.to_le_bytes())?;
    }
    pay_from_vault(set, vault, mint, owner_token, token, amount, dec)
}

// ---------------------------------------------------------------------------------------------
// Requests.

fn request_signer_parts(r: &[u8]) -> Result<([u8; 32], [u8; 8], [u8; 1]), ProgramError> {
    Ok((arr(r, rq::REQUESTER)?, arr(r, rq::NONCE)?, [r[rq::BUMP]]))
}

fn create_request(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, requester, req, escrow, server, set, requester_token, mint, token, _system] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    signer(requester)?;
    check(server, id, sv::LEN, &sv::MAGIC)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    let nonce: [u8; 8] = ix_arr(d, 0)?;
    let fee = u64::from_le_bytes(ix_arr(d, 8)?);
    let bond = u64::from_le_bytes(ix_arr(d, 16)?);
    let deadline = u64::from_le_bytes(ix_arr(d, 24)?);
    let require_auth = *d.get(32).ok_or(BAD)?;
    let template: [u8; 32] = ix_arr(d, 33)?;
    let url_len = usize::from(u16::from_le_bytes(ix_arr(d, 65)?));
    let url = d.get(67..67 + url_len).ok_or(BAD)?;
    let claim_window = u64::from_le_bytes(ix_arr(d, 67 + url_len)?);
    let qb = d.get(75 + url_len..).ok_or(BAD)?;
    if require_auth > 1 || url_len > rq::MAX_URL || qb.len() != core::mem::size_of::<Query>() {
        return Err(BAD);
    }
    // The query is copied into an aligned buffer and checked before anything is created.
    let mut qbuf = [0u64; tail::QUERY_SPACE / 8];
    // SAFETY: `qbuf` is `QUERY_SPACE >= size_of::<Query>()` bytes.
    let qbytes = unsafe { core::slice::from_raw_parts_mut(qbuf.as_mut_ptr().cast::<u8>(), tail::QUERY_SPACE) };
    qbytes[..qb.len()].copy_from_slice(qb);
    let query: &Query = pod_ref(qbytes)?;
    if query.validate().is_err() {
        return Err(e(err::QUERY));
    }
    let (slot, _) = chain::clock()?;
    if deadline <= slot || claim_window == 0 {
        return Err(e(err::DEADLINE));
    }
    let dec = chain::dregg_decimals(mint)?;
    let bump = create_pda(id, payer, req, &[REQUEST_SEED, requester.address().as_ref(), &nonce], tail::LEN, id)?;
    let escrow_bump = create_pda(id, payer, escrow, &[ESCROW_SEED, req.address().as_ref()], chain::TOKEN_ACCOUNT_LEN, &chain::TOKEN_2022)?;
    chain::init_token_account(token, escrow, mint, req.address())?;
    chain::transfer(token, requester_token, mint, escrow, requester, fee, dec, &[])?;
    let (server_id, t) = {
        let s = server.try_borrow()?;
        let t = set.try_borrow()?[st::T];
        (arr::<32>(&s, sv::SERVER_ID)?, t)
    };
    let mut r = req.try_borrow_mut()?;
    r[..8].copy_from_slice(&rq::MAGIC);
    r[rq::STATE] = rq::OPEN;
    r[rq::BUMP] = bump;
    r[rq::ESCROW_BUMP] = escrow_bump;
    r[rq::REQUIRE_AUTHENTICATED] = require_auth;
    wr(&mut r, rq::NONCE, &nonce)?;
    wr(&mut r, rq::REQUESTER, requester.address().as_ref())?;
    wr(&mut r, rq::SEAT_SET, set.address().as_ref())?;
    wr(&mut r, rq::SERVER, server.address().as_ref())?;
    wr(&mut r, rq::SERVER_ID, &server_id)?;
    wr(&mut r, rq::TEMPLATE, &template)?;
    r[rq::THRESHOLD] = t;
    wr(&mut r, rq::CREATED_SLOT, &slot.to_le_bytes())?;
    wr(&mut r, rq::DEADLINE_SLOT, &deadline.to_le_bytes())?;
    wr(&mut r, rq::FEE, &fee.to_le_bytes())?;
    wr(&mut r, rq::BOND, &bond.to_le_bytes())?;
    wr(&mut r, rq::CLAIM_WINDOW, &claim_window.to_le_bytes())?;
    wr(&mut r, rq::URL_LEN, &(url_len as u16).to_le_bytes())?;
    wr(&mut r, rq::URL, url)?;
    wr(&mut r, tail::QUERY, &qbytes[..tail::QUERY_SPACE])
}

fn load_request(id: &Address, req: &AccountView) -> ProgramResult {
    check(req, id, tail::LEN, &rq::MAGIC)
}

fn before_deadline(r: &[u8], slot: u64) -> ProgramResult {
    if slot > rd_u64(r, rq::DEADLINE_SLOT)? {
        return Err(e(err::DEADLINE));
    }
    Ok(())
}

fn claim(id: &Address, a: &mut [AccountView], _d: &[u8]) -> ProgramResult {
    let [prover, req, prover_token, escrow, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(prover)?;
    load_request(id, req)?;
    let dec = chain::dregg_decimals(mint)?;
    let (slot, unix) = chain::clock()?;
    let bond = {
        let r = req.try_borrow()?;
        if r[rq::STATE] != rq::OPEN {
            return Err(e(err::WRONG_STATE));
        }
        before_deadline(&r, slot)?;
        check_escrow(id, req, &r, escrow)?;
        rd_u64(&r, rq::BOND)?
    };
    chain::transfer(token, prover_token, mint, escrow, prover, bond, dec, &[])?;
    let mut r = req.try_borrow_mut()?;
    r[rq::STATE] = rq::CLAIMED;
    wr(&mut r, rq::SUBMITTER, prover.address().as_ref())?;
    wr(&mut r, rq::CLAIM_SLOT, &slot.to_le_bytes())?;
    wr(&mut r, tail::CLAIM_UNIX, &unix.to_le_bytes())
}

fn check_escrow(id: &Address, req: &AccountView, r: &[u8], escrow: &AccountView) -> ProgramResult {
    check_escrow_at(id, req.address(), r, escrow)
}

fn check_escrow_at(id: &Address, req: &Address, r: &[u8], escrow: &AccountView) -> ProgramResult {
    let addr = Address::create_program_address(&[ESCROW_SEED, req.as_ref(), &[r[rq::ESCROW_BUMP]]], id).map_err(|_| STATE)?;
    if escrow.address() != &addr {
        return Err(STATE);
    }
    Ok(())
}

/// The statement as the request demands it (Mode C, chain-ordered release).
fn check_statement(id: &Address, req: &AccountView, r: &[u8], set: &[u8], s: &Statement, unix: i64, claim_unix: i64) -> ProgramResult {
    let bad = || e(err::STATEMENT);
    s.check_chain_profile(id.as_array(), &arr(set, st::GENESIS)?).map_err(|_| bad())?;
    if s.request_account != *req.address().as_array()
        || s.submitter != arr::<32>(r, rq::SUBMITTER)?
        || s.server_id != arr::<32>(r, rq::SERVER_ID)?
        || s.template != arr::<32>(r, rq::TEMPLATE)?
        || s.release != Release::ChainOrdered
        || s.resp_commit != [0; 32]
        || s.binding != 0
        || s.split != 0
        || s.suite != SUITE_CHACHA20_POLY1305_SHA256
        || s.seats != set[st::N]
        || s.threshold != set[st::T]
    {
        return Err(bad());
    }
    match s.engine {
        ENGINE_AUTHENTICATED_SHARED => {}
        ENGINE_ASYMMETRIC_SHARED if r[rq::REQUIRE_AUTHENTICATED] == 0 => {}
        _ => return Err(e(err::ENGINE)),
    }
    let t = i64::try_from(s.time_unix).map_err(|_| bad())?;
    // The session ran after the claim (allowing clock skew) and recently.
    if t + STATEMENT_SKEW < claim_unix || (unix - t).abs() > STATEMENT_SKEW {
        return Err(e(err::STALE));
    }
    Ok(())
}

fn commit(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [submitter, req, set, slot_hashes] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(submitter)?;
    load_request(id, req)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    if *slot_hashes.address().as_array() != pqtlsn_sol_wire::slots::ID {
        return Err(e(err::SLOT));
    }
    if d.len() != STATEMENT_LEN + 36 {
        return Err(BAD);
    }
    let s = Statement::from_bytes(&d[..STATEMENT_LEN]).map_err(|_| e(err::STATEMENT))?;
    let resp: [u8; 32] = ix_arr(d, STATEMENT_LEN)?;
    let n_records = u32::from_le_bytes(ix_arr(d, STATEMENT_LEN + 32)?);
    if n_records == 0 {
        return Err(BAD);
    }
    let (slot, unix) = chain::clock()?;
    {
        let r = req.try_borrow()?;
        // One commitment per request, under either engine: the seats' signatures name the
        // statement, which under chain order names no response, so the records committed here are
        // the only ones a signature can ever open (see `ix::COMMIT`).
        if r[rq::STATE] != rq::CLAIMED || r[rq::SUBMITTER..rq::SUBMITTER + 32] != *submitter.address().as_array() {
            return Err(e(err::WRONG_STATE));
        }
        if slot > rd_u64(&r, rq::CLAIM_SLOT)?.saturating_add(rd_u64(&r, rq::CLAIM_WINDOW)?) {
            return Err(e(err::WINDOW));
        }
        if r[rq::SEAT_SET..rq::SEAT_SET + 32] != *set.address().as_array() {
            return Err(STATE);
        }
        before_deadline(&r, slot)?;
        let claim_unix = i64::from_le_bytes(arr(&r, tail::CLAIM_UNIX)?);
        check_statement(id, req, &r, &set.try_borrow()?, &s, unix, claim_unix)?;
        // The session began after a slot at or after the claim, inside the claim window: the
        // statement's slot hash is the chain's (seats checked the same on their own validators).
        let claim = rd_u64(&r, rq::CLAIM_SLOT)?;
        if s.slot < claim
            || s.slot > claim.saturating_add(rd_u64(&r, rq::CLAIM_WINDOW)?)
            || pqtlsn_sol_wire::slots::hash_of(&slot_hashes.try_borrow()?, s.slot) != Some(s.slot_hash)
        {
            return Err(e(err::SLOT));
        }
    }
    let digest = s.digest(&SolKeccak);
    let mut r = req.try_borrow_mut()?;
    r[rq::STATE] = rq::COMMITTED;
    r[rq::ENGINE] = s.engine;
    wr(&mut r, rq::ATTESTED, &0u32.to_le_bytes())?;
    wr(&mut r, rq::STATEMENT_DIGEST, &digest)?;
    wr(&mut r, rq::RESP_COMMIT, &resp)?;
    wr(&mut r, rq::SATS_COMMIT, &s.sats_commit)?;
    wr(&mut r, rq::SID, &s.sid)?;
    wr(&mut r, rq::N_RECORDS, &n_records.to_le_bytes())?;
    wr(&mut r, rq::COMMIT_SLOT, &slot.to_le_bytes())
}

fn attest(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, req, set] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    load_request(id, req)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    let k = usize::from(*d.first().ok_or(BAD)?);
    if k >= st::MAX {
        return Err(BAD);
    }
    let sig = d.get(1..).ok_or(BAD)?;
    let (slot, _) = chain::clock()?;
    let digest = {
        let r = req.try_borrow()?;
        if !(r[rq::STATE] == rq::COMMITTED || r[rq::STATE] == rq::OPENING) {
            return Err(e(err::WRONG_STATE));
        }
        if r[rq::SEAT_SET..rq::SEAT_SET + 32] != *set.address().as_array() {
            return Err(STATE);
        }
        before_deadline(&r, slot)?;
        if rd_u32(&r, rq::ATTESTED)? & (1 << k) != 0 {
            return Err(e(err::ALREADY_ATTESTED));
        }
        arr::<32>(&r, rq::STATEMENT_DIGEST)?
    };
    {
        let mut s = set.try_borrow_mut()?;
        if k >= usize::from(s[st::N]) {
            return Err(BAD);
        }
        seat_live(&s, k, slot)?;
        let leaf = verify_seat(&s, k, &digest, sig)? as usize;
        let at = st::seat(k) + st::LEAVES + leaf / 8;
        if s[at] & (1 << (leaf % 8)) != 0 {
            return Err(e(err::LEAF_USED));
        }
        s[at] |= 1 << (leaf % 8);
    }
    let mut r = req.try_borrow_mut()?;
    let m = rd_u32(&r, rq::ATTESTED)? | 1 << k;
    wr(&mut r, rq::ATTESTED, &m.to_le_bytes())
}

/// The request's query and open state, split from one borrow of its data.
fn tail_mut(r: &mut [u8]) -> Result<(&Query, &mut OpenState), ProgramError> {
    let (head, open) = r.split_at_mut(tail::OPEN);
    let q: &Query = pod_ref(&head[tail::QUERY..tail::QUERY + tail::QUERY_SPACE])?;
    Ok((q, pod_mut(open)?))
}

fn reveal(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [opener, req] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(opener)?;
    load_request(id, req)?;
    let sats: [u8; 32] = ix_arr(d, 0)?;
    if d.len() != 32 {
        return Err(BAD);
    }
    let (slot, _) = chain::clock()?;
    let mut r = req.try_borrow_mut()?;
    before_deadline(&r, slot)?;
    match r[rq::STATE] {
        rq::COMMITTED => {}
        // A silent opener may be replaced; the stream restarts from record 0.
        rq::OPENING if slot >= rd_u64(&r, tail::LAST_SLOT)?.saturating_add(OPENER_TIMEOUT_SLOTS) => {}
        _ => return Err(e(err::WRONG_STATE)),
    }
    if rd_u32(&r, rq::ATTESTED)?.count_ones() < u32::from(r[rq::THRESHOLD]) {
        return Err(e(err::QUORUM));
    }
    if digest::sats_commitment(&SolKeccak, &sats) != arr::<32>(&r, rq::SATS_COMMIT)? {
        return Err(e(err::SATS));
    }
    r[rq::STATE] = rq::OPENING;
    wr(&mut r, tail::OPENER, opener.address().as_ref())?;
    wr(&mut r, tail::LAST_SLOT, &slot.to_le_bytes())?;
    let (q, o) = tail_mut(&mut r)?;
    o.reveal(&SolSha, q, &sats);
    Ok(())
}

fn stream(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [opener, req] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(opener)?;
    load_request(id, req)?;
    let (&flags, rest) = d.split_first().ok_or(BAD)?;
    let (slot, _) = chain::clock()?;
    let mut r = req.try_borrow_mut()?;
    if r[rq::STATE] != rq::OPENING {
        return Err(e(err::WRONG_STATE));
    }
    if r[tail::OPENER..tail::OPENER + 32] != *opener.address().as_array() {
        return Err(e(err::OPENER));
    }
    before_deadline(&r, slot)?;
    let sid = arr::<32>(&r, rq::SID)?;
    let resp = arr::<32>(&r, rq::RESP_COMMIT)?;
    let n_records = rd_u32(&r, rq::N_RECORDS)?;
    wr(&mut r, tail::LAST_SLOT, &slot.to_le_bytes())?;
    let progress = {
        let (q, o) = tail_mut(&mut r)?;
        let ct = if flags & ix::STREAM_BEGIN != 0 {
            let header: [u8; 5] = ix_arr(rest, 0)?;
            let tag: [u8; 16] = ix_arr(rest, 5)?;
            o.begin(&SolKeccak, n_records, &header, &tag).map_err(stream_err)?;
            &rest[21..]
        } else if flags == 0 {
            rest
        } else {
            return Err(BAD);
        };
        o.ciphertext(&SolKeccak, &SolSha, q, &sid, n_records, &resp, ct).map_err(stream_err)?
    };
    match progress {
        Progress::More => Ok(()),
        Progress::Reset => {
            // The stream did not match the commitment: back to record 0 under the same secret.
            let secret = {
                let (_, o) = tail_mut(&mut r)?;
                o.secret_at_reveal()
            };
            let (q, o) = tail_mut(&mut r)?;
            o.reveal(&SolSha, q, &secret);
            Ok(())
        }
        Progress::Done(outcome) => conclude(&mut r, outcome, slot),
    }
}

fn stream_err(x: StreamError) -> ProgramError {
    let _ = x;
    e(err::STREAM)
}

fn conclude(r: &mut [u8], outcome: Outcome, slot: u64) -> ProgramResult {
    wr(r, rq::RESULT_SLOT, &slot.to_le_bytes())?;
    match outcome {
        Outcome::Fulfilled(out) => {
            r[rq::STATE] = rq::FULFILLED;
            wr(r, rq::RESULT_CODE, &0u32.to_le_bytes())?;
            r[rq::RESULT_KIND] = out.kind;
            let v = out.value();
            r[rq::RESULT_LEN] = v.len() as u8;
            wr(r, rq::RESULT_DATE, &out.date_unix.to_le_bytes())?;
            wr(r, rq::RESULT_VALUE, v)
        }
        Outcome::Unanswered(code) => {
            r[rq::STATE] = rq::UNANSWERED;
            wr(r, rq::RESULT_CODE, &code.to_le_bytes())
        }
        Outcome::Faulted(code) => {
            r[rq::STATE] = rq::FAULTED;
            wr(r, rq::RESULT_CODE, &(0x100 | code).to_le_bytes())
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Settlement.

fn settle(id: &Address, a: &mut [AccountView], _d: &[u8]) -> ProgramResult {
    let [req, escrow, set, vault, prover_token, requester_token, opener_token, treasury, mint, token, cfg] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    load_request(id, req)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    check_config_treasury(id, cfg, treasury)?;
    check_vault(id, set, vault)?;
    let dec = chain::dregg_decimals(mint)?;
    let (slot, _) = chain::clock()?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    let mut seats_silent = false;
    let (state, fee, bond, submitter, requester, nonce, bump, attested, opener) = {
        let mut r = req.try_borrow_mut()?;
        if r[rq::SETTLED] != 0 {
            return Err(e(err::WRONG_STATE));
        }
        if r[rq::SEAT_SET..rq::SEAT_SET + 32] != *set.address().as_array() {
            return Err(STATE);
        }
        check_escrow_at(id, &req_addr, &r, escrow)?;
        let mut state = r[rq::STATE];
        if state < rq::FULFILLED {
            let window_over = state == rq::CLAIMED && slot > rd_u64(&r, rq::CLAIM_SLOT)?.saturating_add(rd_u64(&r, rq::CLAIM_WINDOW)?);
            if slot <= rd_u64(&r, rq::DEADLINE_SLOT)? && !window_over {
                return Err(e(err::TOO_EARLY));
            }
            // Committed in time but never released: the prover did its part.
            seats_silent = state == rq::COMMITTED;
            state = rq::EXPIRED;
            r[rq::STATE] = state;
        }
        r[rq::SETTLED] = 1;
        let claimed = r[rq::SUBMITTER..rq::SUBMITTER + 32] != [0; 32];
        let (requester, nonce, bump) = request_signer_parts(&r)?;
        (
            state,
            rd_u64(&r, rq::FEE)?,
            if claimed { rd_u64(&r, rq::BOND)? } else { 0 },
            arr::<32>(&r, rq::SUBMITTER)?,
            requester,
            nonce,
            bump,
            rd_u32(&r, rq::ATTESTED)?,
            arr::<32>(&r, tail::OPENER)?,
        )
    };
    let (seats_bps, burn_bps, treasury_bps, opener_reward) = {
        let c = cfg.try_borrow()?;
        let b = |i: usize| u128::from(u16::from_le_bytes([c[i], c[i + 1]]));
        (b(config::SEATS_BPS), b(config::BURN_BPS), b(config::TREASURY_BPS), rd_u64(&c, config::OPENER_REWARD)?)
    };
    chain::check_token_account(requester_token, &requester)?;
    let seeds = [Seed::from(REQUEST_SEED), Seed::from(&requester), Seed::from(&nonce), Seed::from(&bump)];
    let sg = [Signer::from(&seeds)];
    let pay = |to: &AccountView, amount: u64| chain::transfer(token, escrow, mint, to, req, amount, dec, &sg);
    // Whoever concluded an opening is reimbursed first, from the fee.
    let concluded = matches!(state, rq::FULFILLED | rq::UNANSWERED | rq::FAULTED);
    let reward = if concluded { opener_reward.min(fee) } else { 0 };
    if reward > 0 {
        chain::check_token_account(opener_token, &opener)?;
        pay(opener_token, reward)?;
    }
    let fee = fee - reward;
    match state {
        // The prover ran an honest session whatever the server answered: it is paid, bond back.
        rq::FULFILLED | rq::UNANSWERED => {
            chain::check_token_account(prover_token, &submitter)?;
            let part = |bps: u128| (u128::from(fee) * bps / 10_000) as u64;
            let (seats_amt, burn_amt, treasury_amt) = (part(seats_bps), part(burn_bps), part(treasury_bps));
            let prover_amt = fee - seats_amt - burn_amt - treasury_amt;
            pay(prover_token, prover_amt.checked_add(bond).ok_or(ProgramError::ArithmeticOverflow)?)?;
            pay(vault, seats_amt)?;
            pay(treasury, treasury_amt)?;
            chain::burn(token, escrow, mint, req, burn_amt, dec, &sg)?;
            // The seats' share is owed to the attesting seats, equally; the remainder to the first.
            let k = u64::from(attested.count_ones().max(1));
            let mut s = set.try_borrow_mut()?;
            let mut first = true;
            for i in 0..usize::from(s[st::N]) {
                if attested & (1 << i) == 0 {
                    continue;
                }
                let share = seats_amt / k + if first { seats_amt % k } else { 0 };
                first = false;
                let at = st::seat(i) + st::EARNED;
                let v = rd_u64(&s, at)?.checked_add(share).ok_or(ProgramError::ArithmeticOverflow)?;
                wr(&mut s, at, &v.to_le_bytes())?;
            }
            Ok(())
        }
        rq::EXPIRED if seats_silent => {
            chain::check_token_account(prover_token, &submitter)?;
            pay(requester_token, fee)?;
            pay(prover_token, bond)
        }
        // Faulted or expired otherwise: the requester gets the fee (less any opener's reward) and
        // the bond.
        _ => pay(requester_token, fee.checked_add(bond).ok_or(ProgramError::ArithmeticOverflow)?),
    }
}

fn close_request(id: &Address, a: &mut [AccountView], _d: &[u8]) -> ProgramResult {
    let [requester, req, escrow, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(requester)?;
    load_request(id, req)?;
    let (r_req, nonce, bump) = {
        let r = req.try_borrow()?;
        if r[rq::SETTLED] == 0 {
            return Err(e(err::WRONG_STATE));
        }
        check_escrow(id, req, &r, escrow)?;
        request_signer_parts(&r)?
    };
    if r_req != *requester.address().as_array() {
        return Err(SIGNER);
    }
    let seeds = [Seed::from(REQUEST_SEED), Seed::from(&r_req), Seed::from(&nonce), Seed::from(&bump)];
    chain::close_token_account(token, escrow, requester, req, &[Signer::from(&seeds)])?;
    let lamports = req.lamports();
    requester.set_lamports(requester.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    req.set_lamports(0);
    req.close()
}

// ---------------------------------------------------------------------------------------------
// Slashing a seat that signed two digests with one leaf.

const SLASH_MAGIC: [u8; 8] = *b"PQSLSLS1";
const SLASH_LEN: usize = 8 + 1 + 3 + 4 + 4 + 32 + 4;

fn slash_stage(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [challenger, slash, set, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    check(set, id, st::LEN, &st::MAGIC)?;
    let k = usize::from(*d.first().ok_or(BAD)?);
    let digest: [u8; 32] = ix_arr(d, 1)?;
    let sig = d.get(33..).ok_or(BAD)?;
    let (leaf, epoch) = {
        let s = set.try_borrow()?;
        if k >= usize::from(s[st::N]) {
            return Err(BAD);
        }
        (verify_seat(&s, k, &digest, sig)?, rd_u32(&s, st::seat(k) + st::EPOCH)?)
    };
    create_pda(id, challenger, slash, &[SLASH_SEED, challenger.address().as_ref(), set.address().as_ref()], SLASH_LEN, id)?;
    let mut x = slash.try_borrow_mut()?;
    x[..8].copy_from_slice(&SLASH_MAGIC);
    x[8] = k as u8;
    wr(&mut x, 12, &leaf.to_le_bytes())?;
    wr(&mut x, 16, &epoch.to_le_bytes())?;
    wr(&mut x, 20, &digest)
}

fn slash_finish(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [challenger, slash, set, vault, challenger_token, mint, token] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    signer(challenger)?;
    check(slash, id, SLASH_LEN, &SLASH_MAGIC)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    check_vault(id, set, vault)?;
    let dec = chain::dregg_decimals(mint)?;
    let addr = Address::find_program_address(&[SLASH_SEED, challenger.address().as_ref(), set.address().as_ref()], id).0;
    if slash.address() != &addr {
        return Err(STATE);
    }
    let digest: [u8; 32] = ix_arr(d, 0)?;
    let sig = d.get(32..).ok_or(BAD)?;
    let (k, leaf, epoch, first) = {
        let x = slash.try_borrow()?;
        (usize::from(x[8]), rd_u32(&x, 12)?, rd_u32(&x, 16)?, arr::<32>(&x, 20)?)
    };
    let stake = {
        let mut s = set.try_borrow_mut()?;
        let at = st::seat(k);
        if digest == first || rd_u32(&s, at + st::EPOCH)? != epoch || verify_seat(&s, k, &digest, sig)? != leaf {
            return Err(e(err::SLASH));
        }
        let stake = rd_u64(&s, at + st::STAKE)?;
        wr(&mut s, at + st::STAKE, &0u64.to_le_bytes())?;
        stake
    };
    pay_from_vault(set, vault, mint, challenger_token, token, stake, dec)?;
    let lamports = slash.lamports();
    challenger.set_lamports(challenger.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    slash.set_lamports(0);
    slash.close()
}
