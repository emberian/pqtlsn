//! The entrypoint: account checks, token movements and the seven instructions over the crate's
//! pure rules.

use crate::layout::{payment as P, vault as V};
use crate::{refuse, row, state, Payment, Propose};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pqtlsn_sol_program::chain::{self, SolKeccak};
use pqtlsn_sol_token as dregg;
use pqtlsn_sol_wire::account::{self, seat as st};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process, 18);

/// The sol-pqtlsn deployment whose seats a payment pins and whose requests are evidence.
const BASE: Address = Address::new_from_array(pqtlsn_sol_wire::deployment::BASE_PROGRAM);

const fn no(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

/// The event tag of every log (`sol_log_data`): `[TAG, kind, payment (32), ...]`.
const EVENT: &[u8] = b"pqtlsn-escrow";
const EV_PROPOSED: u8 = 0;
const EV_ACCEPTED: u8 = 1;
const EV_EVIDENCE: u8 = 3;
const EV_CONCEDED: u8 = 4;
const EV_SETTLED: u8 = 5;
const EV_CLOSED: u8 = 6;

pub fn process(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let (&op, d) = d.split_first().ok_or(no(refuse::TERMS))?;
    match op {
        0 => propose(id, a, d),
        1 => accept(id, a, d),
        2 => close(id, a, d, true),
        3 => submit(id, a, d),
        4 => concede(id, a, d),
        5 => settle(id, a, d),
        6 => close(id, a, d, false),
        _ => Err(no(refuse::TERMS)),
    }
}

fn signer(a: &AccountView) -> ProgramResult {
    if a.is_signer() {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}

fn empty(d: &[u8]) -> ProgramResult {
    if d.is_empty() {
        Ok(())
    } else {
        Err(no(refuse::TERMS))
    }
}

/// The chain clock's Unix seconds (0 before the epoch, which no deadline precedes).
fn now() -> Result<u64, ProgramError> {
    Ok(u64::try_from(Clock::get()?.unix_timestamp).unwrap_or(0))
}

/// Create `acc` at the PDA `seeds ++ [bump]` of this program, owned by `owner`, with `len` bytes,
/// `payer` paying; lamports sent to the address beforehand do not block it.
fn create_pda(id: &Address, payer: &AccountView, acc: &AccountView, seeds: &[&[u8]], len: usize, owner: &Address) -> Result<u8, ProgramError> {
    let (addr, bump) = Address::find_program_address(seeds, id);
    if acc.address() != &addr || !acc.owned_by(&pinocchio_system::ID) || acc.data_len() != 0 || seeds.len() > 4 {
        return Err(no(refuse::ACCOUNT));
    }
    let b = [bump];
    let mut s: [Seed; 5] = [Seed::from(&b[..]), Seed::from(&b[..]), Seed::from(&b[..]), Seed::from(&b[..]), Seed::from(&b[..])];
    for (d, x) in s.iter_mut().zip(seeds) {
        *d = Seed::from(*x);
    }
    let signer = [Signer::from(&s[..=seeds.len()])];
    if acc.lamports() > 0 {
        let need = Rent::get()?.try_minimum_balance(len)?;
        if acc.lamports() < need {
            Transfer { from: payer, to: acc, lamports: need - acc.lamports() }.invoke()?;
        }
        Allocate { account: acc, space: len as u64 }.invoke_signed(&signer)?;
        Assign { account: acc, owner }.invoke_signed(&signer)?;
    } else {
        CreateAccount::with_minimum_balance(payer, acc, len as u64, owner, None)?.invoke_signed(&signer)?;
    }
    Ok(bump)
}

/// The payment is this program's (its bytes are read by [`read`]).
fn payment_ok(id: &Address, pay: &AccountView) -> ProgramResult {
    if !pay.owned_by(id) {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(())
}

/// A payment's fields from its bytes, which this program wrote: a payment's magic, and the length
/// its terms say ([`Payment::kept`]).
fn read(d: &[u8]) -> Result<Payment<'_>, ProgramError> {
    Payment::kept(d).ok_or(no(refuse::ACCOUNT))
}

/// The payment's signer seeds' parts: payer, payee, id and bump.
struct PaymentSeeds {
    payer: [u8; 32],
    payee: [u8; 32],
    id: [u8; 8],
    bump: [u8; 1],
}

impl PaymentSeeds {
    fn of(pay: &AccountView) -> Result<Self, ProgramError> {
        let d = pay.try_borrow()?;
        let f = |at: usize| d.get(at..at + 32).and_then(|s| s.try_into().ok()).ok_or(no(refuse::ACCOUNT));
        Ok(Self {
            payer: f(P::PAYER)?,
            payee: f(P::PAYEE)?,
            id: d[P::ID..P::ID + 8].try_into().map_err(|_| no(refuse::ACCOUNT))?,
            bump: [d[P::BUMP]],
        })
    }
    fn seeds(&self) -> [Seed<'_>; 5] {
        [Seed::from(P::SEED), Seed::from(&self.payer[..]), Seed::from(&self.payee[..]), Seed::from(&self.id[..]), Seed::from(&self.bump[..])]
    }
}

/// The vault is the payment's, at `["pvault", payment, bump]`.
fn vault_ok(id: &Address, pay: &AccountView, vault: &AccountView) -> ProgramResult {
    let bump = pay.try_borrow()?[P::VAULT_BUMP];
    let at = Address::create_program_address(&[V::SEED, pay.address().as_ref(), &[bump]], id).map_err(|_| no(refuse::ACCOUNT))?;
    if vault.address() != &at || !vault.owned_by(&dregg::TOKEN_2022) {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(())
}

/// A token account's amount.
fn amount(t: &AccountView) -> Result<u64, ProgramError> {
    let d = t.try_borrow()?;
    Ok(u64::from_le_bytes(d.get(64..72).and_then(|s| s.try_into().ok()).ok_or(no(refuse::ACCOUNT))?))
}

/// The owner of a seat of [`BASE`]: owned by it, a live seat's length and magic, at the seat PDA of
/// the digest it stores.
fn seat_owner(s: &AccountView) -> Result<[u8; 32], ProgramError> {
    if !s.owned_by(&BASE) {
        return Err(no(refuse::SEAT));
    }
    let d = s.try_borrow()?;
    if st::height_of(&d).is_none() {
        return Err(no(refuse::SEAT));
    }
    let at = Address::create_program_address(&[account::SEAT_SEED, &d[st::DIGEST..st::DIGEST + 32], &[d[st::BUMP]]], &BASE)
        .map_err(|_| no(refuse::SEAT))?;
    if &at != s.address() {
        return Err(no(refuse::SEAT));
    }
    d[st::OWNER..st::OWNER + 32].try_into().map_err(|_| no(refuse::SEAT))
}

fn propose(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, pay, vault, payer_token, mint, token, _system, seats @ ..] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    let p = Propose::parse(d).ok_or(no(refuse::TERMS))?;
    let me = *payer.address().as_array();
    if !p.valid(&me) || seats.len() != p.n_seats() {
        return Err(no(refuse::TERMS));
    }
    let mut pinned = [[0u8; 32]; 1 + crate::MAX_NEUTRAL];
    for (j, s) in seats.iter().enumerate() {
        let owner = seat_owner(s)?;
        // The payer's own seat is the payer's; a neutral seat is neither party's.
        let ok = if j == 0 && p.own_seat { owner == me } else { owner != me && owner != p.payee };
        let addr = *s.address().as_array();
        if !ok || pinned[..j].contains(&addr) {
            return Err(no(refuse::SEAT));
        }
        pinned[j] = addr;
    }
    let dec = dregg::dregg_decimals(mint)?;
    let idb = p.id.to_le_bytes();
    let bump = create_pda(id, payer, pay, &[P::SEED, &me, &p.payee, &idb], p.payment_len(), id)?;
    let vbump = create_pda(id, payer, vault, &[V::SEED, pay.address().as_ref()], dregg::TOKEN_ACCOUNT_LEN, &dregg::TOKEN_2022)?;
    dregg::init_token_account(token, vault, mint, pay.address())?;
    dregg::transfer(token, payer_token, mint, vault, payer, p.amount, dec, &[])?;
    let mut b = pay.try_borrow_mut()?;
    b[..8].copy_from_slice(&P::MAGIC);
    b[P::BUMP] = bump;
    b[P::VAULT_BUMP] = vbump;
    b[P::STATE] = state::PROPOSED;
    p.write(&SolKeccak, BASE.as_array(), &me, &pinned[..seats.len()], &mut b).ok_or(no(refuse::TERMS))?;
    let th: [u8; 32] = b[P::TERMS_HASH..P::TERMS_HASH + 32].try_into().map_err(|_| no(refuse::TERMS))?;
    drop(b);
    chain::log_data(&[EVENT, &[EV_PROPOSED], pay.address().as_ref(), &th]);
    Ok(())
}

fn accept(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payee, pay, vault, payee_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payee)?;
    payment_ok(id, pay)?;
    vault_ok(id, pay, vault)?;
    let t = now()?;
    let deposit = {
        let b = pay.try_borrow()?;
        let k = read(&b)?;
        if k.key(P::PAYEE) != *payee.address().as_array() {
            return Err(no(refuse::PARTY));
        }
        if d != &b[P::TERMS_HASH..P::TERMS_HASH + 32] {
            return Err(no(refuse::TERMS_HASH));
        }
        if k.state() != state::PROPOSED || t > k.u64(P::ACCEPT_BY) {
            return Err(no(refuse::STATE));
        }
        k.u64(P::PAYEE_DEPOSIT)
    };
    // A transfer of nothing is no transfer: a pure payment takes nothing from the payee, whose
    // DREGG account is then not even read.
    let dec = dregg::dregg_decimals(mint)?;
    dregg::transfer(token, payee_token, mint, vault, payee, deposit, dec, &[])?;
    pay.try_borrow_mut()?[P::STATE] = state::ACTIVE;
    chain::log_data(&[EVENT, &[EV_ACCEPTED], pay.address().as_ref()]);
    Ok(())
}

fn submit(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [any, pay, request] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(any)?;
    empty(d)?;
    payment_ok(id, pay)?;
    let t = now()?;
    let e = {
        let b = pay.try_borrow()?;
        let k = read(&b)?;
        // R1: a request of the base program, at the request address of the requester and nonce it
        // records, with the bump it stores: no other account of that program is taken.
        if !request.owned_by(&BASE) {
            return Err(no(refuse::NOT_REQUEST));
        }
        let r = request.try_borrow()?;
        use account::request as rq;
        if !rq::is_request(&r) {
            return Err(no(refuse::NOT_REQUEST));
        }
        let at = Address::create_program_address(
            &[account::REQUEST_SEED, &r[rq::REQUESTER..rq::REQUESTER + 32], &r[rq::NONCE..rq::NONCE + 8], &[r[rq::BUMP]]],
            &BASE,
        )
        .map_err(|_| no(refuse::NOT_REQUEST))?;
        if &at != request.address() {
            return Err(no(refuse::NOT_REQUEST));
        }
        // A seat the payment does not list counts by the appraisal `Commit` copied into the request.
        crate::evidence(&SolKeccak, &k, &r, &pqtlsn_sol_wire::deployment::ATTEST_ROOT, t).map_err(no)?
    };
    crate::take(&mut pay.try_borrow_mut()?, &e).map_err(no)?;
    // The seat's index among the payment's, or 0xff for an attested neutral seat nobody listed.
    let index = [match e.who {
        crate::Who::Seat(i) => i as u8,
        crate::Who::Attested(_) => 0xff,
    }];
    chain::log_data(&[EVENT, &[EV_EVIDENCE], pay.address().as_ref(), request.address().as_ref(), &index]);
    Ok(())
}

/// Pay the whole vault to `to` (a DREGG account of whoever is paid).
fn pay_all(pay: &AccountView, vault: &AccountView, mint: &AccountView, token: &AccountView, to: &AccountView) -> ProgramResult {
    let s = PaymentSeeds::of(pay)?;
    let seeds = s.seeds();
    let signer = [Signer::from(&seeds[..])];
    let dec = dregg::dregg_decimals(mint)?;
    dregg::transfer(token, vault, mint, to, pay, amount(vault)?, dec, &signer)
}

fn finish(pay: &mut AccountView, row: u8, release: bool, t: u64) -> ProgramResult {
    let mut b = pay.try_borrow_mut()?;
    b[P::STATE] = if release { state::RELEASED } else { state::REFUNDED };
    b[P::ROW] = row;
    b[P::SETTLED_AT..P::SETTLED_AT + 8].copy_from_slice(&t.to_le_bytes());
    Ok(())
}

fn concede(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [party, pay, vault, to_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(party)?;
    empty(d)?;
    payment_ok(id, pay)?;
    vault_ok(id, pay, vault)?;
    let (to, release) = {
        let b = pay.try_borrow()?;
        let k = read(&b)?;
        if k.state() != state::ACTIVE {
            return Err(no(refuse::STATE));
        }
        let me = *party.address().as_array();
        if me == k.key(P::PAYER) {
            (k.key(P::PAYEE), true)
        } else if me == k.key(P::PAYEE) {
            (k.key(P::PAYER), false)
        } else {
            return Err(no(refuse::PARTY));
        }
    };
    dregg::token_account(to_token, Some(&to))?;
    pay_all(pay, vault, mint, token, to_token)?;
    finish(pay, row::CONCEDED, release, now()?)?;
    chain::log_data(&[EVENT, &[EV_CONCEDED], pay.address().as_ref(), &[row::CONCEDED, u8::from(release)]]);
    Ok(())
}

fn settle(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [any, pay, vault, to_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(any)?;
    empty(d)?;
    payment_ok(id, pay)?;
    vault_ok(id, pay, vault)?;
    let t = now()?;
    let (row, release) = {
        let b = pay.try_borrow()?;
        let k = read(&b)?;
        let s = crate::settlement(&k, t).ok_or(no(refuse::STATE))?;
        dregg::token_account(to_token, Some(&k.key(if s.1 { P::PAYEE } else { P::PAYER })))?;
        s
    };
    pay_all(pay, vault, mint, token, to_token)?;
    finish(pay, row, release, t)?;
    chain::log_data(&[EVENT, &[EV_SETTLED], pay.address().as_ref(), &[row, u8::from(release)]]);
    Ok(())
}

/// `Cancel` (`cancel`: PROPOSED past `accept_by`) or `Close` (RELEASED or REFUNDED): whatever the
/// vault holds to the payer's token account, the vault and the payment closed, their rent to the
/// payer, who paid it.
fn close(id: &Address, a: &mut [AccountView], d: &[u8], cancel: bool) -> ProgramResult {
    let [any, pay, vault, payer_token, mint, token, payer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(any)?;
    empty(d)?;
    payment_ok(id, pay)?;
    vault_ok(id, pay, vault)?;
    let t = now()?;
    {
        let b = pay.try_borrow()?;
        let k = read(&b)?;
        let ok = if cancel {
            k.state() == state::PROPOSED && t > k.u64(P::ACCEPT_BY)
        } else {
            k.state() == state::RELEASED || k.state() == state::REFUNDED
        };
        if !ok {
            return Err(no(refuse::STATE));
        }
        if payer.address().as_array() != &k.key(P::PAYER) {
            return Err(no(refuse::PARTY));
        }
        dregg::token_account(payer_token, Some(&k.key(P::PAYER)))?;
    }
    pay_all(pay, vault, mint, token, payer_token)?;
    let s = PaymentSeeds::of(pay)?;
    let seeds = s.seeds();
    dregg::close_token_account(token, vault, payer, pay, &[Signer::from(&seeds[..])])?;
    chain::log_data(&[EVENT, &[EV_CLOSED], pay.address().as_ref(), &[u8::from(cancel)]]);
    let lamports = pay.lamports();
    payer.set_lamports(payer.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    pay.set_lamports(0);
    pay.close()
}
