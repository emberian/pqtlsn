//! The entrypoint: account checks, token movements and the seven instructions over the crate's
//! pure rules.

use crate::layout::{bet as B, vault as V};
use crate::{refuse, state, Bet, Propose, Side, Winner};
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

/// The sol-pqtlsn deployment whose seats a bet pins and whose requests are evidence.
const BASE: Address = Address::new_from_array(pqtlsn_sol_wire::deployment::BASE_PROGRAM);

const fn no(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

/// The event tag of every log (`sol_log_data`): `[TAG, kind, bet (32), ...]`.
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

/// The bet is this program's (its bytes are read by [`read`]).
fn bet_ok(id: &Address, bet: &AccountView) -> ProgramResult {
    if !bet.owned_by(id) {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(())
}

/// A bet's fields from its bytes, which this program wrote: a bet's magic, and the length its
/// terms say ([`Bet::kept`]).
fn read(d: &[u8]) -> Result<Bet<'_>, ProgramError> {
    Bet::kept(d).ok_or(no(refuse::ACCOUNT))
}

/// The bet's signer seeds' parts: party A, party B, id and bump.
struct BetSeeds {
    a: [u8; 32],
    b: [u8; 32],
    id: [u8; 8],
    bump: [u8; 1],
}

impl BetSeeds {
    fn of(bet: &AccountView) -> Result<Self, ProgramError> {
        let d = bet.try_borrow()?;
        let f = |at: usize| d.get(at..at + 32).and_then(|s| s.try_into().ok()).ok_or(no(refuse::ACCOUNT));
        Ok(Self { a: f(B::PARTY_A)?, b: f(B::PARTY_B)?, id: d[B::ID..B::ID + 8].try_into().map_err(|_| no(refuse::ACCOUNT))?, bump: [d[B::BUMP]] })
    }
    fn seeds(&self) -> [Seed<'_>; 5] {
        [Seed::from(B::SEED), Seed::from(&self.a[..]), Seed::from(&self.b[..]), Seed::from(&self.id[..]), Seed::from(&self.bump[..])]
    }
}

/// The vault is the bet's, at `["bvault", bet, bump]`.
fn vault_ok(id: &Address, bet: &AccountView, vault: &AccountView) -> ProgramResult {
    let bump = bet.try_borrow()?[B::VAULT_BUMP];
    let at = Address::create_program_address(&[V::SEED, bet.address().as_ref(), &[bump]], id).map_err(|_| no(refuse::ACCOUNT))?;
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
    let [party_a, bet, vault, a_token, mint, token, _system, seats @ ..] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(party_a)?;
    let p = Propose::parse(d).ok_or(no(refuse::TERMS))?;
    let pa = *party_a.address().as_array();
    if !p.valid(&pa) || seats.len() != 2 + usize::from(p.n_neutral) {
        return Err(no(refuse::TERMS));
    }
    let mut pinned = [[0u8; 32]; 2 + crate::MAX_NEUTRAL];
    for (j, s) in seats.iter().enumerate() {
        let owner = seat_owner(s)?;
        // Each party's own seat is owned by that party; a neutral seat by neither.
        let ok = match j {
            crate::SEAT_A => owner == pa,
            crate::SEAT_B => owner == p.party_b,
            _ => owner != pa && owner != p.party_b,
        };
        let addr = *s.address().as_array();
        if !ok || pinned[..j].contains(&addr) {
            return Err(no(refuse::SEAT));
        }
        pinned[j] = addr;
    }
    let dec = dregg::dregg_decimals(mint)?;
    let idb = p.id.to_le_bytes();
    let bump = create_pda(id, party_a, bet, &[B::SEED, &pa, &p.party_b, &idb], p.bet_len(), id)?;
    let vbump = create_pda(id, party_a, vault, &[V::SEED, bet.address().as_ref()], dregg::TOKEN_ACCOUNT_LEN, &dregg::TOKEN_2022)?;
    dregg::init_token_account(token, vault, mint, bet.address())?;
    dregg::transfer(token, a_token, mint, vault, party_a, p.stake_a, dec, &[])?;
    let mut b = bet.try_borrow_mut()?;
    b[..8].copy_from_slice(&B::MAGIC);
    b[B::BUMP] = bump;
    b[B::VAULT_BUMP] = vbump;
    b[B::STATE] = state::PROPOSED;
    p.write(&SolKeccak, BASE.as_array(), &pa, &pinned[..seats.len()], &mut b).ok_or(no(refuse::TERMS))?;
    let th: [u8; 32] = b[B::TERMS_HASH..B::TERMS_HASH + 32].try_into().map_err(|_| no(refuse::TERMS))?;
    drop(b);
    chain::log_data(&[EVENT, &[EV_PROPOSED], bet.address().as_ref(), &th]);
    Ok(())
}

fn accept(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [party_b, bet, vault, b_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(party_b)?;
    bet_ok(id, bet)?;
    vault_ok(id, bet, vault)?;
    let (slot, _) = chain::clock()?;
    let stake_b = {
        let b = bet.try_borrow()?;
        let k = read(&b)?;
        if k.key(B::PARTY_B) != *party_b.address().as_array() {
            return Err(no(refuse::PARTY));
        }
        if d != &b[B::TERMS_HASH..B::TERMS_HASH + 32] {
            return Err(no(refuse::TERMS_HASH));
        }
        if k.state() != state::PROPOSED || slot > k.u64(B::ACCEPT_DEADLINE_SLOT) {
            return Err(no(refuse::STATE));
        }
        k.u64(B::STAKE_B)
    };
    let dec = dregg::dregg_decimals(mint)?;
    dregg::transfer(token, b_token, mint, vault, party_b, stake_b, dec, &[])?;
    bet.try_borrow_mut()?[B::STATE] = state::ACTIVE;
    chain::log_data(&[EVENT, &[EV_ACCEPTED], bet.address().as_ref()]);
    Ok(())
}

fn submit(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, bet, request, record] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    empty(d)?;
    bet_ok(id, bet)?;
    let c = Clock::get()?;
    let now = u64::try_from(c.unix_timestamp).unwrap_or(0);
    let e = {
        let b = bet.try_borrow()?;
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
        // The seat's attestation account is read only for a seat the bet does not list, which
        // counts only by what its record says (a listed seat counts by its address, and a seat
        // with no record of the base program is refused): the record at the seat's attestation
        // PDA, checked by the bump it stores.
        let seat: [u8; 32] = r[rq::SEAT..rq::SEAT + 32].try_into().map_err(|_| no(refuse::NOT_REQUEST))?;
        let rec = if k.seat_index(&seat).is_none() && record.owned_by(&BASE) {
            let d = record.try_borrow()?;
            let bump = [*d.get(pqtlsn_sol_wire::attest::attestation::BUMP).ok_or(no(refuse::ACCOUNT))?];
            let at = Address::create_program_address(&[pqtlsn_sol_wire::attest::ATTEST_SEED, &seat, &bump], &BASE).map_err(|_| no(refuse::ACCOUNT))?;
            if record.address() != &at {
                return Err(no(refuse::ACCOUNT));
            }
            Some(d)
        } else {
            None
        };
        crate::evidence(&SolKeccak, &k, &r, rec.as_deref(), &pqtlsn_sol_wire::deployment::ATTEST_ROOT, now).map_err(no)?
    };
    crate::take(&mut bet.try_borrow_mut()?, &e, c.slot).map_err(no)?;
    let side = [match e.side {
        Side::A => 1u8,
        Side::B => 2,
    }];
    // The seat's index among the bet's, or 0xff for an attested neutral seat nobody listed.
    let index = [match e.who {
        crate::Who::Seat(i) => i as u8,
        crate::Who::Attested(_) => 0xff,
    }];
    chain::log_data(&[EVENT, &[EV_EVIDENCE], bet.address().as_ref(), request.address().as_ref(), &index, &side]);
    Ok(())
}

/// Pay the whole vault to `to` (a DREGG account of `owner`), or `first` of it to `to` and the rest
/// to `rest`; returns what was paid.
#[allow(clippy::too_many_arguments)]
fn pay(
    bet: &AccountView,
    vault: &AccountView,
    mint: &AccountView,
    token: &AccountView,
    to: &AccountView,
    first: Option<u64>,
    rest: Option<&AccountView>,
) -> ProgramResult {
    let s = BetSeeds::of(bet)?;
    let seeds = s.seeds();
    let signer = [Signer::from(&seeds[..])];
    let dec = dregg::dregg_decimals(mint)?;
    let have = amount(vault)?;
    let x = first.map_or(have, |f| f.min(have));
    dregg::transfer(token, vault, mint, to, bet, x, dec, &signer)?;
    if let Some(r) = rest {
        dregg::transfer(token, vault, mint, r, bet, have - x, dec, &signer)?;
    }
    Ok(())
}

fn finish(bet: &mut AccountView, row: u8, w: Winner, slot: u64) -> ProgramResult {
    let mut b = bet.try_borrow_mut()?;
    b[B::STATE] = if w == Winner::Refund { state::REFUNDED } else { state::SETTLED };
    b[B::ROW] = row;
    b[B::WINNER] = w as u8;
    b[B::SETTLE_SLOT..B::SETTLE_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    Ok(())
}

fn concede(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [loser, bet, vault, winner_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(loser)?;
    empty(d)?;
    bet_ok(id, bet)?;
    vault_ok(id, bet, vault)?;
    let (winner, w) = {
        let b = bet.try_borrow()?;
        let k = read(&b)?;
        if k.state() != state::ACTIVE && k.state() != state::WINDOW {
            return Err(no(refuse::STATE));
        }
        let me = *loser.address().as_array();
        if me == k.key(B::PARTY_A) {
            (k.key(B::PARTY_B), Winner::B)
        } else if me == k.key(B::PARTY_B) {
            (k.key(B::PARTY_A), Winner::A)
        } else {
            return Err(no(refuse::PARTY));
        }
    };
    dregg::token_account(winner_token, Some(&winner))?;
    pay(bet, vault, mint, token, winner_token, None, None)?;
    let (slot, _) = chain::clock()?;
    finish(bet, 0, w, slot)?;
    chain::log_data(&[EVENT, &[EV_CONCEDED], bet.address().as_ref(), &[0, w as u8]]);
    Ok(())
}

fn settle(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, bet, vault, a_token, b_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    empty(d)?;
    bet_ok(id, bet)?;
    vault_ok(id, bet, vault)?;
    let (slot, _) = chain::clock()?;
    let (o, stake_b) = {
        let b = bet.try_borrow()?;
        let k = read(&b)?;
        if !crate::settleable(&b, slot) {
            return Err(no(refuse::STATE));
        }
        dregg::token_account(a_token, Some(&k.key(B::PARTY_A)))?;
        dregg::token_account(b_token, Some(&k.key(B::PARTY_B)))?;
        (crate::outcome(k.for_a(), k.for_b(), b[B::N_ATT_A], b[B::N_ATT_B], b[B::Q]), k.u64(B::STAKE_B))
    };
    match o.winner {
        Winner::A => pay(bet, vault, mint, token, a_token, None, None)?,
        Winner::B => pay(bet, vault, mint, token, b_token, None, None)?,
        // B its stake, A the rest: its stake (and anything else sent to the vault).
        Winner::Refund => pay(bet, vault, mint, token, b_token, Some(stake_b), Some(a_token))?,
    }
    finish(bet, o.row, o.winner, slot)?;
    chain::log_data(&[EVENT, &[EV_SETTLED], bet.address().as_ref(), &[o.row, o.winner as u8]]);
    Ok(())
}

/// `CancelUnaccepted` (`cancel`: PROPOSED past the accept deadline) or `Close` (SETTLED or
/// REFUNDED): whatever the vault holds to A's token account, the vault and the bet closed, their
/// rent to A.
fn close(id: &Address, a: &mut [AccountView], d: &[u8], cancel: bool) -> ProgramResult {
    let [payer, bet, vault, a_token, mint, token, party_a] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    empty(d)?;
    bet_ok(id, bet)?;
    vault_ok(id, bet, vault)?;
    let (slot, _) = chain::clock()?;
    {
        let b = bet.try_borrow()?;
        let k = read(&b)?;
        let ok = if cancel {
            k.state() == state::PROPOSED && slot > k.u64(B::ACCEPT_DEADLINE_SLOT)
        } else {
            k.state() == state::SETTLED || k.state() == state::REFUNDED
        };
        if !ok {
            return Err(no(refuse::STATE));
        }
        if party_a.address().as_array() != &k.key(B::PARTY_A) {
            return Err(no(refuse::PARTY));
        }
        dregg::token_account(a_token, Some(&k.key(B::PARTY_A)))?;
    }
    pay(bet, vault, mint, token, a_token, None, None)?;
    let s = BetSeeds::of(bet)?;
    let seeds = s.seeds();
    dregg::close_token_account(token, vault, party_a, bet, &[Signer::from(&seeds[..])])?;
    chain::log_data(&[EVENT, &[EV_CLOSED], bet.address().as_ref(), &[u8::from(cancel)]]);
    let lamports = bet.lamports();
    party_a.set_lamports(party_a.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    bet.set_lamports(0);
    bet.close()
}
