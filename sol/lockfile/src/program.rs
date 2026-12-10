//! The entrypoint: account checks, the escrow and its DREGG transfers, over the crate's pure rules.

use crate::layout as L;
use crate::{refuse, Terms, View};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pqtlsn_registry_sentry::{layout::sentry as S, SeatReading};
use pqtlsn_sol_program::chain::{self, SolKeccak};

// The panic handler is pqtlsn-sol-program's (linked as a library).
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process, 10);

/// The upgradeable BPF loader, `BPFLoaderUpgradeab1e11111111111111111111111`.
const UPGRADEABLE_LOADER: Address = Address::new_from_array([
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
]);

const fn no(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

pub fn process(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let (&op, d) = d.split_first().ok_or(no(refuse::TERMS))?;
    match op {
        0 => create(id, a, d),
        1 => post(id, a, d),
        2 => fill(id, a, d),
        3 => seal(id, a, d),
        4 => reclaim(id, a, d),
        5 => close(id, a, d),
        _ => Err(no(refuse::TERMS)),
    }
}

fn slot() -> Result<u64, ProgramError> {
    Ok(Clock::get()?.slot)
}

/// The attestation is this program's, under its magic, of the length its counts give.
fn attestation_ok(id: &Address, att: &AccountView) -> ProgramResult {
    if !att.owned_by(id) || View::new(&att.try_borrow()?).is_none() {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(())
}

fn a32(att: &AccountView, at: usize) -> Result<[u8; 32], ProgramError> {
    Ok(View(&att.try_borrow()?).a32(at))
}

/// The escrow `["escrow", attestation]` with the stored bump, as a signer.
fn escrow_check(id: &Address, att: &AccountView, escrow: &AccountView) -> Result<u8, ProgramError> {
    let bump = att.try_borrow()?[L::ESCROW_BUMP];
    let at = Address::create_program_address(&[L::ESCROW_SEED, att.address().as_ref(), &[bump]], id).map_err(|_| no(refuse::ACCOUNT))?;
    if escrow.address() != &at {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(bump)
}

fn token_amount(t: &AccountView) -> Result<u64, ProgramError> {
    let d = t.try_borrow()?;
    Ok(u64::from_le_bytes(d.get(64..72).ok_or(no(refuse::TOKEN))?.try_into().map_err(|_| no(refuse::TOKEN))?))
}

/// Pay `amount` from the escrow to `to`.
fn pay_out(
    att: &AccountView,
    escrow: &AccountView,
    mint: &AccountView,
    to: &AccountView,
    token: &AccountView,
    bump: u8,
    amount: u64,
) -> ProgramResult {
    let dec = chain::dregg_decimals(mint)?;
    let b = [bump];
    let seeds = [Seed::from(L::ESCROW_SEED), Seed::from(att.address().as_ref()), Seed::from(&b[..])];
    chain::transfer(token, escrow, mint, to, escrow, amount, dec, &[Signer::from(&seeds[..])])
}

fn create(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let (payer, att, sentry, subject, program_data, escrow, mint, token, authority) = match a {
        [p, at, s, sub, pd, e, m, t, _sys] => (p, at, s, sub, pd, e, m, t, None),
        [p, at, s, sub, pd, e, m, t, _sys, au] => (p, at, s, sub, pd, e, m, t, Some(&*au)),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    if !payer.is_signer() || !att.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let t = Terms::parse(d).map_err(no)?;
    if !att.owned_by(id) {
        return Err(no(refuse::ACCOUNT));
    }
    // The sentry: an account under its magic, of the program that owns it.
    if sentry.data_len() != S::LEN || sentry.try_borrow()?[..8] != S::MAGIC {
        return Err(no(refuse::ACCOUNT));
    }
    let sentry_program = sentry.owner();
    // The subject: a program. Upgradeable: its ProgramData names the deploy slot and authority.
    if subject.address().as_array() != &t.subject || !subject.executable() {
        return Err(no(refuse::PROGRAM));
    }
    let (mut deploy_slot, mut upgrade_authority) = (0u64, [0u8; 32]);
    if subject.owned_by(&UPGRADEABLE_LOADER) {
        let s = subject.try_borrow()?;
        if s.len() < 36
            || s[..4] != 2u32.to_le_bytes()
            || s[4..36] != *program_data.address().as_array()
            || !program_data.owned_by(&UPGRADEABLE_LOADER)
        {
            return Err(no(refuse::PROGRAM));
        }
        let p = program_data.try_borrow()?;
        if p.len() < 45 || p[..4] != 3u32.to_le_bytes() {
            return Err(no(refuse::PROGRAM));
        }
        deploy_slot = u64::from_le_bytes(p[4..12].try_into().map_err(|_| no(refuse::PROGRAM))?);
        if p[12] == 1 {
            upgrade_authority.copy_from_slice(&p[13..45]);
        }
    }
    let signed = authority.is_some_and(|au| au.is_signer() && upgrade_authority != [0; 32] && au.address().as_array() == &upgrade_authority);
    // The escrow: a DREGG account at ["escrow", attestation], its own authority.
    chain::dregg_decimals(mint)?;
    let (at, bump) = Address::find_program_address(&[L::ESCROW_SEED, att.address().as_ref()], id);
    if escrow.address() != &at || !escrow.owned_by(&pinocchio_system::ID) || escrow.data_len() != 0 {
        return Err(no(refuse::ACCOUNT));
    }
    let b = [bump];
    let seeds = [Seed::from(L::ESCROW_SEED), Seed::from(att.address().as_ref()), Seed::from(&b[..])];
    let signer = [Signer::from(&seeds[..])];
    if escrow.lamports() > 0 {
        let need = Rent::get()?.try_minimum_balance(chain::TOKEN_ACCOUNT_LEN)?;
        if escrow.lamports() < need {
            Transfer { from: payer, to: escrow, lamports: need - escrow.lamports() }.invoke()?;
        }
        Allocate { account: escrow, space: chain::TOKEN_ACCOUNT_LEN as u64 }.invoke_signed(&signer)?;
        Assign { account: escrow, owner: &chain::TOKEN_2022 }.invoke_signed(&signer)?;
    } else {
        CreateAccount::with_minimum_balance(payer, escrow, chain::TOKEN_ACCOUNT_LEN as u64, &chain::TOKEN_2022, None)?.invoke_signed(&signer)?;
    }
    chain::init_token_account(token, escrow, mint, escrow.address())?;
    let now = slot()?;
    let (pk, sk) = (*payer.address().as_array(), *sentry.address().as_array());
    t.write(&mut att.try_borrow_mut()?, &pk, &sk, sentry_program.as_array(), &upgrade_authority, signed, deploy_slot, bump, now).map_err(no)
}

fn payer_ok(att: &AccountView, payer: &AccountView) -> ProgramResult {
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if a32(att, L::PAYER)? != *payer.address().as_array() {
        return Err(no(refuse::NOT_PAYER));
    }
    Ok(())
}

fn post(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, att] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    attestation_ok(id, att)?;
    payer_ok(att, payer)?;
    crate::post(&SolKeccak, &mut att.try_borrow_mut()?, d).map_err(no)
}

fn fill(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [att, seat_reading, escrow, requester_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    attestation_ok(id, att)?;
    let mut c = crate::Cur(d);
    let index = usize::from(c.u16().map_err(no)?);
    c.end().map_err(no)?;
    // The seat reading: written by the attestation's sentry program, so its fields are the sentry's.
    let sentry_program = Address::new_from_array(a32(att, L::SENTRY_PROGRAM)?);
    if !seat_reading.owned_by(&sentry_program) {
        return Err(no(refuse::SENTRY));
    }
    let sr = SeatReading::from_bytes(&seat_reading.try_borrow()?).ok_or(no(refuse::SENTRY))?;
    let bump = escrow_check(id, att, escrow)?;
    let f = crate::fill(&SolKeccak, &mut att.try_borrow_mut()?, index, &sr, seat_reading.address().as_array(), slot()?).map_err(no)?;
    if f.pay > 0 {
        chain::check_token_account(requester_token, &sr.requester).map_err(|_| no(refuse::TOKEN))?;
        pay_out(att, escrow, mint, requester_token, token, bump, f.pay)?;
    }
    Ok(())
}

fn seal(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, att, payer_token, escrow, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    attestation_ok(id, att)?;
    payer_ok(att, payer)?;
    crate::Cur(d).end().map_err(no)?;
    escrow_check(id, att, escrow)?;
    let deposit = crate::seal(&mut att.try_borrow_mut()?, slot()?).map_err(no)?;
    let dec = chain::dregg_decimals(mint)?;
    chain::transfer(token, payer_token, mint, escrow, payer, deposit, dec, &[])
}

/// The escrow's whole balance (anything sent to it included) to the payer's DREGG account.
fn drain(att: &AccountView, escrow: &AccountView, payer_token: &AccountView, mint: &AccountView, token: &AccountView, bump: u8) -> ProgramResult {
    chain::check_token_account(payer_token, &a32(att, L::PAYER)?).map_err(|_| no(refuse::TOKEN))?;
    let amount = token_amount(escrow)?;
    pay_out(att, escrow, mint, payer_token, token, bump, amount)
}

fn reclaim(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [att, escrow, payer_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    attestation_ok(id, att)?;
    crate::Cur(d).end().map_err(no)?;
    let bump = escrow_check(id, att, escrow)?;
    crate::reclaim(&mut att.try_borrow_mut()?, slot()?).map_err(no)?;
    drain(att, escrow, payer_token, mint, token, bump)
}

fn close(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, att, escrow, payer_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    attestation_ok(id, att)?;
    payer_ok(att, payer)?;
    crate::Cur(d).end().map_err(no)?;
    if att.try_borrow()?[L::STATE] == crate::OPEN {
        return Err(no(refuse::STATE));
    }
    let bump = escrow_check(id, att, escrow)?;
    drain(att, escrow, payer_token, mint, token, bump)?;
    let b = [bump];
    let seeds = [Seed::from(L::ESCROW_SEED), Seed::from(att.address().as_ref()), Seed::from(&b[..])];
    chain::close_token_account(token, escrow, payer, escrow, &[Signer::from(&seeds[..])])?;
    let lamports = att.lamports();
    payer.set_lamports(payer.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    att.set_lamports(0);
    att.close()
}
