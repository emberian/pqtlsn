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
use pqtlsn_sol_program::chain::SolKeccak;
use pqtlsn_sol_token as dregg;
use pqtlsn_sol_wire::account;

// The panic handler is pqtlsn-sol-program's (linked as a library).
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process, 18);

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
        6 => flag(id, a, d),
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
    let dec = dregg::dregg_decimals(mint)?;
    let b = [bump];
    let seeds = [Seed::from(L::ESCROW_SEED), Seed::from(att.address().as_ref()), Seed::from(&b[..])];
    dregg::transfer(token, escrow, mint, to, escrow, amount, dec, &[Signer::from(&seeds[..])])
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
    dregg::dregg_decimals(mint)?;
    let (at, bump) = Address::find_program_address(&[L::ESCROW_SEED, att.address().as_ref()], id);
    if escrow.address() != &at || !escrow.owned_by(&pinocchio_system::ID) || escrow.data_len() != 0 {
        return Err(no(refuse::ACCOUNT));
    }
    let b = [bump];
    let seeds = [Seed::from(L::ESCROW_SEED), Seed::from(att.address().as_ref()), Seed::from(&b[..])];
    let signer = [Signer::from(&seeds[..])];
    if escrow.lamports() > 0 {
        let need = Rent::get()?.try_minimum_balance(dregg::TOKEN_ACCOUNT_LEN)?;
        if escrow.lamports() < need {
            Transfer { from: payer, to: escrow, lamports: need - escrow.lamports() }.invoke()?;
        }
        Allocate { account: escrow, space: dregg::TOKEN_ACCOUNT_LEN as u64 }.invoke_signed(&signer)?;
        Assign { account: escrow, owner: &dregg::TOKEN_2022 }.invoke_signed(&signer)?;
    } else {
        CreateAccount::with_minimum_balance(payer, escrow, dregg::TOKEN_ACCOUNT_LEN as u64, &dregg::TOKEN_2022, None)?.invoke_signed(&signer)?;
    }
    dregg::init_token_account(token, escrow, mint, escrow.address())?;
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
        dregg::token_account(requester_token, Some(&sr.requester)).map_err(|_| no(refuse::TOKEN))?;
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
    let dec = dregg::dregg_decimals(mint)?;
    dregg::transfer(token, payer_token, mint, escrow, payer, deposit, dec, &[])
}

/// The escrow's balance (anything sent to it included), less `keep`, to the payer's DREGG account.
#[allow(clippy::too_many_arguments)]
fn drain(
    att: &AccountView,
    escrow: &AccountView,
    payer_token: &AccountView,
    mint: &AccountView,
    token: &AccountView,
    bump: u8,
    keep: u64,
) -> ProgramResult {
    dregg::token_account(payer_token, Some(&a32(att, L::PAYER)?)).map_err(|_| no(refuse::TOKEN))?;
    let amount = token_amount(escrow)?.saturating_sub(keep);
    if amount == 0 {
        return Ok(());
    }
    pay_out(att, escrow, mint, payer_token, token, bump, amount)
}

fn reclaim(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [att, escrow, payer_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    attestation_ok(id, att)?;
    crate::Cur(d).end().map_err(no)?;
    let bump = escrow_check(id, att, escrow)?;
    let now = slot()?;
    crate::reclaim(&mut att.try_borrow_mut()?, now).map_err(no)?;
    let keep = crate::watch_reserve(&att.try_borrow()?, now);
    drain(att, escrow, payer_token, mint, token, bump, keep)
}

fn close(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, att, escrow, payer_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    attestation_ok(id, att)?;
    payer_ok(att, payer)?;
    crate::Cur(d).end().map_err(no)?;
    if att.try_borrow()?[L::STATE] == crate::OPEN {
        return Err(no(refuse::STATE));
    }
    // The watch pool is the keepers' until the watch ends.
    if crate::watch_reserve(&att.try_borrow()?, slot()?) > 0 {
        return Err(no(refuse::NOT_YET));
    }
    let bump = escrow_check(id, att, escrow)?;
    drain(att, escrow, payer_token, mint, token, bump, 0)?;
    let b = [bump];
    let seeds = [Seed::from(L::ESCROW_SEED), Seed::from(att.address().as_ref()), Seed::from(&b[..])];
    dregg::close_token_account(token, escrow, payer, escrow, &[Signer::from(&seeds[..])])?;
    let lamports = att.lamports();
    payer.set_lamports(payer.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    att.set_lamports(0);
    att.close()
}

/// The request is an account of the base program
/// ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]) at the PDA of its requester and nonce with the
/// bump it stores (no other account that program owns is taken for one).
fn request_ok(request: &AccountView) -> ProgramResult {
    use account::request as rq;
    let sol = &Address::new_from_array(pqtlsn_sol_wire::deployment::BASE_PROGRAM);
    if !request.owned_by(sol) {
        return Err(no(refuse::EVIDENCE));
    }
    let r = request.try_borrow()?;
    if !rq::is_request(&r) {
        return Err(no(refuse::EVIDENCE));
    }
    let at = Address::create_program_address(
        &[account::REQUEST_SEED, &r[rq::REQUESTER..rq::REQUESTER + 32], &r[rq::NONCE..rq::NONCE + 8], &[r[rq::BUMP]]],
        sol,
    )
    .map_err(|_| no(refuse::EVIDENCE))?;
    if &at != request.address() {
        return Err(no(refuse::EVIDENCE));
    }
    Ok(())
}

/// The evidence `request` offers for (`kind`, crate, version) under the source sentry's keys and
/// the attestation's seats, measurements and provers, the template recomputed here; `record` is
/// the base program's attestation account of the request's seat, existing or not.
#[inline(never)]
fn evidence(
    att: &AccountView,
    source: &AccountView,
    request: &AccountView,
    record: &AccountView,
    kind: u8,
    krate: &[u8],
    version: &[u8],
) -> Result<crate::Evidence, ProgramError> {
    use pqtlsn_registry_sentry as rs;
    let (want_source, want_at) = match kind {
        crate::YANKED => (rs::SOURCE_CRATES_IO, a32(att, L::SENTRY)?),
        crate::ADVISORY => (rs::SOURCE_OSV, a32(att, L::OSV_SENTRY)?),
        _ => return Err(no(refuse::KIND)),
    };
    if want_at == [0; 32] {
        return Err(no(refuse::KIND));
    }
    let sentry_program = Address::new_from_array(a32(att, L::SENTRY_PROGRAM)?);
    if source.address().as_array() != &want_at || !source.owned_by(&sentry_program) || source.data_len() != S::LEN {
        return Err(no(refuse::SENTRY));
    }
    let c = source.try_borrow()?;
    if c[..8] != S::MAGIC || c[S::SOURCE] != want_source {
        return Err(no(refuse::SENTRY));
    }
    request_ok(request)?;
    let mut ids = [[0u8; 32]; S::MAX_KEYS];
    let nk = usize::from(c[S::N_KEYS]).min(S::MAX_KEYS);
    for (k, id) in ids.iter_mut().enumerate().take(nk) {
        id.copy_from_slice(&c[S::SERVER_IDS + 32 * k..S::SERVER_IDS + 32 * (k + 1)]);
    }
    let a = att.try_borrow()?;
    let v = View(&a);
    let host = &c[S::NAME..S::NAME + usize::from(c[S::NAME_LEN]).min(S::MAX_NAME)];
    let template = rs::template_digest(&SolKeccak, want_source, host, krate, version).ok_or(no(refuse::EVIDENCE))?;
    let terms = rs::Terms {
        source: want_source,
        server_ids: &ids[..nk],
        accept: v.accept(),
        root: pqtlsn_sol_wire::deployment::ATTEST_ROOT,
        template,
        krate,
        version,
    };
    let now = u64::try_from(Clock::get()?.unix_timestamp).unwrap_or(0);
    let r = request.try_borrow()?;
    let at = *request.address().as_array();
    // The seat's record: at ["attest", seat] of the base program, so that none is left out.
    let sol = Address::new_from_array(pqtlsn_sol_wire::deployment::BASE_PROGRAM);
    let seat = r.get(account::request::SEAT..account::request::SEAT + 32).ok_or(no(refuse::EVIDENCE))?;
    if record.address() != &Address::find_program_address(&[pqtlsn_sol_wire::attest::ATTEST_SEED, seat], &sol).0 {
        return Err(no(refuse::ACCOUNT));
    }
    let rec = if record.owned_by(&sol) { Some(record.try_borrow()?) } else { None };
    let requester: [u8; 32] = r[account::request::REQUESTER..account::request::REQUESTER + 32].try_into().map_err(|_| no(refuse::EVIDENCE))?;
    if kind == crate::YANKED {
        let x = rs::reading_of(&r, at, &terms, rec.as_deref(), now, None).map_err(|_| no(refuse::EVIDENCE))?;
        Ok(crate::Evidence {
            request: at,
            seat: x.seat,
            requester,
            date: x.date,
            slot: x.slot,
            listed: x.yanked,
            id: [0; rs::MAX_ADVISORY_ID],
            id_len: 0,
        })
    } else {
        let x = rs::advisory_of(&r, at, &terms, rec.as_deref(), now).map_err(|_| no(refuse::EVIDENCE))?;
        Ok(crate::Evidence { request: at, seat: x.seat, requester, date: x.date, slot: x.slot, listed: x.listed(), id: x.id, id_len: x.id_len })
    }
}

fn flag(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, att, fl, source, request, record, escrow, mint, token, _system, requester_tokens @ ..] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    attestation_ok(id, att)?;
    let mut c = crate::Cur(d);
    let index = c.u16().map_err(no)?;
    let kind = c.u8().map_err(no)?;
    c.end().map_err(no)?;
    // The entry's names, copied out of the attestation.
    let mut names = [0u8; 128];
    let (cl, vl) = {
        let a = att.try_borrow()?;
        let e = View(&a).entry(usize::from(index)).ok_or(no(refuse::INDEX))?;
        let (cl, vl) = (e.krate.len(), e.version.len());
        names.get_mut(..cl).ok_or(no(refuse::ACCOUNT))?.copy_from_slice(e.krate);
        names.get_mut(cl..cl + vl).ok_or(no(refuse::ACCOUNT))?.copy_from_slice(e.version);
        (cl, vl)
    };
    let ev = evidence(att, source, request, record, kind, &names[..cl], &names[cl..cl + vl])?;
    // The flag account: ["flag", attestation, index, kind], created by the first flagger.
    let ix = index.to_le_bytes();
    let k = [kind];
    let (at, bump) = Address::find_program_address(&[L::FLAG_SEED, att.address().as_ref(), &ix, &k], id);
    if fl.address() != &at {
        return Err(no(refuse::ACCOUNT));
    }
    if !fl.owned_by(id) {
        if fl.data_len() != 0 || !fl.owned_by(&pinocchio_system::ID) {
            return Err(no(refuse::ACCOUNT));
        }
        let b = [bump];
        let seeds = [Seed::from(L::FLAG_SEED), Seed::from(att.address().as_ref()), Seed::from(&ix[..]), Seed::from(&k[..]), Seed::from(&b[..])];
        let signer = [Signer::from(&seeds[..])];
        let len = L::flag::LEN;
        if fl.lamports() > 0 {
            let need = Rent::get()?.try_minimum_balance(len)?;
            if fl.lamports() < need {
                Transfer { from: payer, to: fl, lamports: need - fl.lamports() }.invoke()?;
            }
            Allocate { account: fl, space: len as u64 }.invoke_signed(&signer)?;
            Assign { account: fl, owner: id }.invoke_signed(&signer)?;
        } else {
            CreateAccount::with_minimum_balance(payer, fl, len as u64, id, None)?.invoke_signed(&signer)?;
        }
    }
    let now = slot()?;
    let out = {
        let att_at = *att.address().as_array();
        crate::flag(&mut att.try_borrow_mut()?, &mut fl.try_borrow_mut()?, &att_at, usize::from(index), kind, bump, &ev, now).map_err(no)?
    };
    if out.pay_each > 0 {
        let bump = escrow_check(id, att, escrow)?;
        if requester_tokens.len() < out.n_payees {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        for (to, owner) in requester_tokens.iter().zip(&out.payees[..out.n_payees]) {
            dregg::token_account(to, Some(owner)).map_err(|_| no(refuse::TOKEN))?;
            pay_out(att, escrow, mint, to, token, bump, out.pay_each)?;
        }
    }
    Ok(())
}
