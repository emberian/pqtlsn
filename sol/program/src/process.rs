//! The instructions. Layouts: `pqtlsn_sol_wire::{account, ix}`; the request account's tail past
//! `account::request::HEAD_LEN` is [`tail`].

use crate::chain::{self, SolKeccak, SolSha};
use crate::open::{OpenError, OpenState, Outcome, Progress, QueryResult, Readers};
use crate::tail;

#[path = "attest.rs"]
mod attest;
#[path = "attest_doc.rs"]
mod attest_doc;
use pinocchio::sysvars::{rent::Rent, Sysvar};
use pinocchio::Resize;
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pqtlsn_sbf_crypto::hkdf::Sha256 as _;
use pqtlsn_sol_extract::{Extractor, Query};
use pqtlsn_sol_wire::account::{request as rq, seat as st, *};
use pqtlsn_sol_wire::combos;
use pqtlsn_sol_wire::release::{self, SeatRelease, MASKED_LEN};
use pqtlsn_sol_wire::statement::{Statement, STATEMENT_LEN};
use pqtlsn_sol_wire::{digest, ix, jorts, Keccak};

/// `PostFact` and `FactRelease`: a request whose disclosure is a fact.
mod fact;

const BAD: ProgramError = ProgramError::InvalidInstructionData;
const STATE: ProgramError = ProgramError::InvalidAccountData;
const SIGNER: ProgramError = ProgramError::MissingRequiredSignature;

/// Custom error codes (`ProgramError::Custom`).
pub mod err {
    pub const WRONG_STATE: u32 = 1;
    pub const DEADLINE: u32 = 2;
    pub const STATEMENT: u32 = 3;
    // 4 (an engine the chain path does not take) is retired and not reused: the engine is one of
    // the session rules of `pqtlsn_sol_wire::combos`, refused as `STATEMENT`.
    pub const SIGNATURE: u32 = 5;
    pub const LEAF_USED: u32 = 6;
    // 7 retired (a second release by a seat: the release concludes the request).
    // 8 retired (a reconstruction naming other than `t` shares).
    /// The seat's masked secret, xor the posted pad, is not the secret the statement commits to.
    pub const SATS: u32 = 9;
    /// `Open` past the conclusion, or over records `Seal` would not have taken (unreachable for a
    /// sealed buffer: see `open::OpenState::open`).
    pub const OPEN: u32 = 11;
    pub const QUERY: u32 = 12;
    pub const TOO_EARLY: u32 = 13;
    pub const STALE: u32 = 14;
    // 15 retired (slashing). 16 retired (a withdrawal above a seat's earned fees).
    // 17 retired (a configuration).
    pub const WINDOW: u32 = 18;
    pub const SEAT_EXPIRED: u32 = 19;
    // 20 retired (the statement's slot, design D7).
    /// The pad and salt posted at `Seal` do not open the statement's pad commitment (under a fact:
    /// are not zero).
    pub const PAD: u32 = 21;
    /// The account to close is still referred to (a request whose buffer is open).
    pub const IN_USE: u32 = 22;
    /// The template's bytes do not hash to the template digest the request names.
    pub const TEMPLATE: u32 = 23;
    /// The request's terms do not fit its mode (a self-proving request with a prover fee, a named
    /// prover, a claim window or a prover paid only on a match; a pool request with no claim window,
    /// no template bytes, a shape other than joint, or a fact to disclose).
    pub const MODE: u32 = 24;
    /// The response buffer: a write past its end or after `Seal`, or a buffer that is not whole
    /// records with application-data headers at `Seal`.
    pub const BUFFER: u32 = 25;
    /// The request's policy (`account::request::REQUEST_SHAPE`, `DISCLOSURE`, `FACT_POLICY`,
    /// `PROVER_PAY`): one this program does not know at creation, or at `Commit` a statement whose split, engine,
    /// or check the policy does not allow (`pqtlsn_sol_wire::combos::serve`); or a secret
    /// released for a request that discloses only a fact.
    pub const POLICY: u32 = 26;
    /// A claim by a key other than the prover the request names (`account::request::PROVER`).
    pub const NOT_NAMED: u32 = 27;
    /// A seat created with, or rotating to, a Jorts key the program accepted before
    /// (`account::key`): its spent leaves would sign again.
    pub const KEY_USED: u32 = 28;
    /// The builders' account is not the associated token account of the build's builders
    /// (`chain::BUILDER_OWNER`) for the pinned mint (at `Settle`: of the wallet the request stored,
    /// `account::request::BUILDER_WALLET`, when it stores one); or, at `CreateRequest`, it does
    /// not exist or does not take a plain transfer (`chain::builder_account_takes`), so nothing is
    /// funded against it.
    pub const BUILDER: u32 = 29;
    /// An attested-seat instruction refused (`attest`): the quote, the collateral or the binding
    /// did not check; the log names why.
    pub const ATTESTATION: u32 = 30;
    /// At `Seal`, the buffer does not hash to the response commitment the submitter seals: a write
    /// missing or not the submitter's (an RPC endpoint that reported a write it dropped).
    pub const RESPONSE: u32 = 31;
    /// `RotateSeatRoot` of an attested seat (`account::seat::ATTESTED_UNTIL` not zero): its key is
    /// the one its attestation names, for good.
    pub const SEAT_ATTESTED: u32 = 32;
    /// A release by an attested seat whose last registration no longer counts
    /// (`account::seat::ATTESTED_UNTIL` before the clock): it registers a fresh quote first.
    pub const ATTESTATION_LAPSED: u32 = 33;
}

fn e(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

/// Statement time against the clock at commit, seconds.
pub const STATEMENT_SKEW: i64 = 300;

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

/// `n` values of `T` in place at the start of `d`, as for [`pod_ref`].
fn pod_slice<T>(d: &[u8], n: usize) -> Result<&[T], ProgramError> {
    if d.len() < n * core::mem::size_of::<T>() || d.as_ptr() as usize % core::mem::align_of::<T>() != 0 {
        return Err(STATE);
    }
    // SAFETY: as for `pod_ref`, for `n` consecutive values.
    Ok(unsafe { core::slice::from_raw_parts(d.as_ptr().cast::<T>(), n) })
}

fn pod_slice_mut<T>(d: &mut [u8], n: usize) -> Result<&mut [T], ProgramError> {
    if d.len() < n * core::mem::size_of::<T>() || d.as_ptr() as usize % core::mem::align_of::<T>() != 0 {
        return Err(STATE);
    }
    // SAFETY: as for `pod_mut`, for `n` consecutive values.
    Ok(unsafe { core::slice::from_raw_parts_mut(d.as_mut_ptr().cast::<T>(), n) })
}

fn pod_ref<T>(d: &[u8]) -> Result<&T, ProgramError> {
    if d.len() < core::mem::size_of::<T>() || d.as_ptr() as usize % core::mem::align_of::<T>() != 0 {
        return Err(STATE);
    }
    // SAFETY: as for `pod_mut`.
    Ok(unsafe { &*d.as_ptr().cast::<T>() })
}

/// Query `i` of the queries `queries` (`QUERY_SIZE` bytes each), copied into the aligned `buf`.
fn query_in<'a>(queries: &[u8], i: usize, buf: &'a mut [u64; rq::QUERY_SIZE.div_ceil(8)]) -> Result<&'a Query, ProgramError> {
    let q = queries.get(i * rq::QUERY_SIZE..(i + 1) * rq::QUERY_SIZE).ok_or(BAD)?;
    // SAFETY: `buf` is at least `QUERY_SIZE` bytes.
    let bytes = unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), rq::QUERY_SIZE) };
    bytes.copy_from_slice(q);
    pod_ref(bytes)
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
    let prefunded = target.lamports() > 0;
    let b = [bump];
    let mut s: [Seed; 5] = [Seed::from(&b), Seed::from(&b), Seed::from(&b), Seed::from(&b), Seed::from(&b)];
    if seeds.len() > 4 {
        return Err(BAD);
    }
    for (i, x) in seeds.iter().enumerate() {
        s[i] = Seed::from(*x);
    }
    s[seeds.len()] = Seed::from(&b);
    let pda = [Signer::from(&s[..seeds.len() + 1])];
    if prefunded {
        // Anyone may send lamports to an address before it exists, and `CreateAccount` refuses an
        // address holding any: top it up, then allocate and assign it as the PDA.
        let need = Rent::get()?.try_minimum_balance(len)?;
        let have = target.lamports();
        if have < need {
            Transfer { from: payer, to: target, lamports: need - have }.invoke()?;
        }
        Allocate { account: target, space: len as u64 }.invoke_signed(&pda)?;
        Assign { account: target, owner }.invoke_signed(&pda)?;
    } else {
        CreateAccount::with_minimum_balance(payer, target, len as u64, owner, None)?.invoke_signed(&pda)?;
    }
    Ok(bump)
}

// ---------------------------------------------------------------------------------------------
// Dispatch.

pub fn process(id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (&op, d) = data.split_first().ok_or(BAD)?;
    match op {
        ix::CREATE_SEAT => create_seat(id, accounts, d),
        ix::ROTATE_SEAT_ROOT => rotate_seat_root(id, accounts, d),
        ix::CREATE_REQUEST => create_request(id, accounts, d),
        ix::CLAIM => claim(id, accounts, d),
        ix::COMMIT => commit(id, accounts, d),
        ix::RELEASE => release(id, accounts, d),
        ix::WRITE => write(id, accounts, d),
        ix::SEAL => seal(id, accounts, d),
        ix::OPEN => open(id, accounts, d),
        ix::CLOSE_BUFFER => close_buffer(id, accounts, d),
        ix::SETTLE => settle(id, accounts, d),
        ix::CLOSE_REQUEST => close_request(id, accounts, d),
        ix::EXPIRE_SEAT => expire_seat(id, accounts, d),
        ix::CLOSE_SEAT => close_seat(id, accounts, d),
        pqtlsn_sol_wire::fact::POST_FACT => fact::post_fact(id, accounts, d),
        pqtlsn_sol_wire::fact::FACT_RELEASE => fact::fact_release(id, accounts, d),
        pqtlsn_sol_wire::attest::POST_TDX_CA => attest::post_ca(id, accounts, d),
        pqtlsn_sol_wire::attest::POST_TDX_CRL => attest::post_crl(id, accounts, d),
        pqtlsn_sol_wire::attest::POST_TDX_TCB_INFO => attest::post_tcb_info(id, accounts, d),
        pqtlsn_sol_wire::attest::POST_TDX_QE_IDENTITY => attest::post_qe_identity(id, accounts, d),
        pqtlsn_sol_wire::attest::REGISTER_ATTESTED_SEAT => attest::register(id, accounts, d),
        pqtlsn_sol_wire::attest::TDX_BUFFER_WRITE => attest::buffer_write(id, accounts, d),
        pqtlsn_sol_wire::attest::TDX_BUFFER_POST => attest::buffer_post(id, accounts, d),
        pqtlsn_sol_wire::attest::TDX_BUFFER_CLOSE => attest::buffer_close(id, accounts, d),
        pqtlsn_sol_wire::attest_doc::POST_ATTEST_DOC => attest_doc::post(id, accounts, d),
        _ => Err(BAD),
    }
}

// ---------------------------------------------------------------------------------------------
// Seats.

/// Move all of `from`'s lamports to `to` and close `from` (an account this program owns).
fn close_into(from: &mut AccountView, to: &mut AccountView) -> ProgramResult {
    let lamports = from.lamports();
    to.set_lamports(to.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    from.set_lamports(0);
    from.close()
}

/// The owner creates its seat. The address is the digest of the owner and everything the seat is
/// created with: a seat closed and made again with another key lands elsewhere, and a closed
/// seat's tombstone keeps even the same contents from coming back. The owner's signature is also
/// what names the seat's link key ([`st::LINK_KEY`]): nothing changes it afterwards.
fn create_seat(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [owner, seat, key_record, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(owner)?;
    let digest = st::digest(&SolKeccak, owner.address().as_array(), d).ok_or(BAD)?;
    let expiry = u64::from_le_bytes(ix_arr(d, st::CREATE_EXPIRY)?);
    let (slot, _) = chain::clock()?;
    if expiry <= slot {
        return Err(BAD);
    }
    // The seat first: the same contents again meet the tombstone; another seat with this key
    // meets the key's record.
    let bump = create_pda(id, owner, seat, &[SEAT_SEED, &digest], st::LEN, id)?;
    register_key(id, owner, key_record, &ix_arr(d, st::CREATE_PK)?)?;
    let seat_addr = Address::new_from_array(*seat.address().as_array());
    let mut s = seat.try_borrow_mut()?;
    s[..8].copy_from_slice(&st::MAGIC);
    s[st::OWNER..st::OWNER + 32].copy_from_slice(owner.address().as_ref());
    s[st::DIGEST..st::DIGEST + 32].copy_from_slice(&digest);
    s[st::GENESIS..st::GENESIS + 32].copy_from_slice(&d[..st::CREATE_PK]);
    s[st::PK_SEED..st::PK_SEED + 40].copy_from_slice(&d[st::CREATE_PK..st::CREATE_EXPIRY]);
    s[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&d[st::CREATE_EXPIRY..st::CREATE_LINK_KEY]);
    s[st::LINK_KEY..st::LINK_KEY + 32].copy_from_slice(&d[st::CREATE_LINK_KEY..st::CREATE_LEN]);
    // What the address was derived from, kept for good: the account opens its own address after
    // any rotation or early expiry (`st::opening`).
    s[st::FIRST_PK_SEED..st::FIRST_EXPIRY].copy_from_slice(&d[st::CREATE_PK..st::CREATE_EXPIRY]);
    s[st::FIRST_EXPIRY..st::FIRST_EXPIRY + 8].copy_from_slice(&d[st::CREATE_EXPIRY..st::CREATE_LINK_KEY]);
    s[st::BUMP] = bump;
    seat_event(event::REGISTER, &seat_addr, &s)
}

/// Log the seat's current key and expiry: the seat's audit trail.
fn seat_event(kind: u8, seat: &Address, s: &[u8]) -> ProgramResult {
    let epoch = arr::<4>(s, st::EPOCH)?;
    let pk = arr::<40>(s, st::PK_SEED)?;
    let expiry = arr::<8>(s, st::EXPIRY)?;
    let parts: [&[u8]; 6] = [event::TAG, &[kind], seat.as_ref(), &epoch, &pk, &expiry];
    chain::log_data(&parts);
    Ok(())
}

fn seat_live(s: &[u8], slot: u64) -> ProgramResult {
    if slot > rd_u64(s, st::EXPIRY)? {
        return Err(e(err::SEAT_EXPIRED));
    }
    Ok(())
}

/// An attested seat ([`st::ATTESTED_UNTIL`] not zero) releases only while a registration of it
/// counts: until that time, its last second included. With `RegisterAttestedSeat` taking only a
/// seat that never released and `RotateSeatRoot` refusing an attested one, every release such a
/// seat lands is its attested key's, at most `pqtlsn_attest::ATTESTATION_PERIOD_S` after a fresh
/// quote of it was checked (`pqtlsn_sol_wire::attest::attested_answer`). A seat that was never
/// attested is held to no time.
fn attestation_counts(s: &[u8], unix: i64) -> ProgramResult {
    let until = rd_u32(s, st::ATTESTED_UNTIL)?;
    if until != 0 && unix > i64::from(until) {
        return Err(e(err::ATTESTATION_LAPSED));
    }
    Ok(())
}

/// The seat's owner ends its key now (sol-review F8e: only the owner, so a requester cannot silence
/// a seat a committed request is waiting on).
fn expire_seat(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [owner, seat] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(owner)?;
    check(seat, id, st::LEN, &st::MAGIC)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    let (slot, _) = chain::clock()?;
    let seat_addr = Address::new_from_array(*seat.address().as_array());
    let mut s = seat.try_borrow_mut()?;
    if s[st::OWNER..st::OWNER + 32] != *owner.address().as_array() {
        return Err(SIGNER);
    }
    // The last live slot is the one before this: the key is dead in the rest of this slot too, so
    // it can neither release nor rotate itself a new expiry after the owner ended it (review K3).
    // Slot 0 has none before it (a local cluster's first slot): the owner expires from slot 1.
    if slot == 0 {
        return Err(e(err::TOO_EARLY));
    }
    let expiry = rd_u64(&s, st::EXPIRY)?.min(slot - 1);
    wr(&mut s, st::EXPIRY, &expiry.to_le_bytes())?;
    seat_event(event::EXPIRE, &seat_addr, &s)
}

/// Verify `sig` by the seat's current key over `msg`, with a leaf that never signed on-chain
/// before, and mark the leaf used (a release; `mark` false for a rotation, which clears the
/// bitmap anyway).
fn sign_once(s: &mut [u8], msg: &[u8; 32], sig: &[u8], mark: bool) -> ProgramResult {
    let pk: [u8; jorts::PK_LEN] = arr(s, st::PK_SEED)?;
    let sig: &[u8; jorts::SIG_LEN] = sig.try_into().map_err(|_| BAD)?;
    let leaf = jorts::verify(&SolKeccak, &pk, msg, sig).ok_or(e(err::SIGNATURE))? as usize;
    let at = st::LEAVES + leaf / 8;
    if s[at] & (1 << (leaf % 8)) != 0 {
        return Err(e(err::LEAF_USED));
    }
    if mark {
        s[at] |= 1 << (leaf % 8);
    }
    Ok(())
}

/// Record the Jorts key `pk` (`pk_seed || pk_root`) as accepted, for good (`account::key`),
/// `payer` paying the record's rent; refused for a key recorded before, so the leaf bitmap a seat
/// starts or clears for `pk` is the only one `pk` ever has (review K1).
fn register_key(id: &Address, payer: &AccountView, record: &mut AccountView, pk: &[u8; 40]) -> ProgramResult {
    let (seed, root) = pk.split_at(20);
    let (addr, _) = Address::find_program_address(&[KEY_SEED, seed, root], id);
    if record.address() != &addr {
        return Err(ProgramError::InvalidSeeds);
    }
    if record.owned_by(id) {
        return Err(e(err::KEY_USED));
    }
    create_pda(id, payer, record, &[KEY_SEED, seed, root], key::LEN, id)?;
    record.try_borrow_mut()?[..8].copy_from_slice(&key::MAGIC);
    Ok(())
}

fn rotate_seat_root(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, seat, key_record, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    check(seat, id, st::LEN, &st::MAGIC)?;
    let seed: [u8; 20] = ix_arr(d, 0)?;
    let root: [u8; 20] = ix_arr(d, 20)?;
    let new_expiry = u64::from_le_bytes(ix_arr(d, 40)?);
    let sig = d.get(48..).ok_or(BAD)?;
    let (slot, _) = chain::clock()?;
    if new_expiry <= slot {
        return Err(BAD);
    }
    // An attested seat keeps the key its attestation names, for good: every release it lands is
    // then that key's.
    if rd_u32(&seat.try_borrow()?, st::ATTESTED_UNTIL)? != 0 {
        return Err(e(err::SEAT_ATTESTED));
    }
    // The new key is one no seat held, this one's current key included: the bitmap cleared below
    // is then the new key's first (review K1).
    register_key(id, payer, key_record, &ix_arr(d, 0)?)?;
    let seat_addr = *seat.address().as_array();
    let mut s = seat.try_borrow_mut()?;
    let epoch = rd_u32(&s, st::EPOCH)?;
    seat_live(&s, slot)?;
    let rotation = ix::Rotation { program_id: *id.as_array(), seat: seat_addr, epoch, new_pk_seed: seed, new_pk_root: root, new_expiry };
    // A leaf that already signed a release cannot sign the rotation too (sol-review F8c).
    sign_once(&mut s, &rotation.digest(&SolKeccak), sig, false)?;
    wr(&mut s, st::PK_SEED, &seed)?;
    wr(&mut s, st::PK_ROOT, &root)?;
    wr(&mut s, st::EPOCH, &epoch.wrapping_add(1).to_le_bytes())?;
    wr(&mut s, st::EXPIRY, &new_expiry.to_le_bytes())?;
    wr(&mut s, st::LEAVES, &[0u8; 128])?;
    seat_event(event::ROTATE, &Address::new_from_array(seat_addr), &s)
}

// ---------------------------------------------------------------------------------------------
// Requests.

fn request_signer_parts(r: &[u8]) -> Result<([u8; 32], [u8; 8], [u8; 1]), ProgramError> {
    Ok((arr(r, rq::REQUESTER)?, arr(r, rq::NONCE)?, [r[rq::BUMP]]))
}

fn create_request(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, requester, req, escrow, seat, requester_token, mint, token, _system, builder_token] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    signer(requester)?;
    // The builders' account must take the share `Settle` pays it before anything is funded.
    if !chain::is_builder_address(builder_token) || !chain::builder_account_takes(builder_token)? {
        return Err(e(err::BUILDER));
    }
    check(seat, id, st::LEN, &st::MAGIC)?;
    let c = ix::CreateRequest::parse(d).ok_or(BAD)?;
    let n_queries = c.query.len() / rq::QUERY_SIZE;
    if c.url.len() > rq::MAX_URL
        || c.query.len() % rq::QUERY_SIZE != 0
        || !(1..=rq::MAX_QUERIES).contains(&n_queries)
        || c.template_bytes.len() > rq::MAX_TEMPLATE
        || c.server_name.is_empty()
    {
        return Err(BAD);
    }
    // The policy: one the table of combinations every component shares takes
    // (`combos::request`: the seat, the prover and the pages decide by the same function, and
    // every policy it takes has a session that can be committed). An unknown mode and the rules
    // about a mode are `MODE`; every other refusal is `POLICY`.
    let Some(policy) = c.policy() else {
        return Err(e(if combos::Mode::from_byte(c.mode).is_none() { err::MODE } else { err::POLICY }));
    };
    match combos::request(&policy) {
        Ok(()) => {}
        Err(combos::Rule::SelfPaysNoProver | combos::Rule::PoolTail | combos::Rule::PoolFact) => return Err(e(err::MODE)),
        Err(_) => return Err(e(err::POLICY)),
    }
    // The mode's parameters. The requester as its own prover: nobody to pay or name, nobody to
    // exclude. A pool prover learns the request from the account: its bytes are required.
    let terms_ok = match policy.mode {
        combos::Mode::SelfProving => c.prover_fee == 0 && c.prover == [0; 32] && c.claim_window == 0,
        combos::Mode::Pool => c.claim_window > 0 && !c.template_bytes.is_empty(),
    };
    if !terms_ok {
        return Err(e(err::MODE));
    }
    // Under a fact a well-formed predicate asking the queries its disclosure does (with the
    // subject flag two, the value and the subject; else one); nothing otherwise.
    let fact_ok = match policy.disclosure {
        combos::Disclosure::Full => c.fact_policy == [0; rq::FACT_POLICY_LEN],
        combos::Disclosure::Fact | combos::Disclosure::FactWithSubject => {
            pqtlsn_sol_wire::fact::FactPolicy::from_bytes(&c.fact_policy).is_some_and(|p| usize::from(p.n_queries()) == n_queries)
        }
    };
    if !fact_ok {
        return Err(e(err::POLICY));
    }
    if !c.template_bytes.is_empty() && digest::template_digest(&SolKeccak, c.template_bytes) != c.template {
        return Err(e(err::TEMPLATE));
    }
    let server_id = digest::server_id(&SolKeccak, c.server_name, &c.spki_sha256).ok_or(BAD)?;
    // Each query is copied into an aligned buffer and checked before anything is created.
    for i in 0..n_queries {
        let mut qbuf = [0u64; rq::QUERY_SIZE.div_ceil(8)];
        if query_in(c.query, i, &mut qbuf)?.validate().is_err() {
            return Err(e(err::QUERY));
        }
    }
    // A fact's queries are ones the fact protocol can serve: its value query selects the JSON
    // type the predicate reads, its subject query a member of the same object. The seat refuses
    // any other only after the session, and the escrow would wait for the deadline (Kimi F4).
    if !matches!(policy.disclosure, combos::Disclosure::Full) {
        let p = pqtlsn_sol_wire::fact::FactPolicy::from_bytes(&c.fact_policy).ok_or(e(err::POLICY))?;
        let (mut b0, mut b1) = ([0u64; rq::QUERY_SIZE.div_ceil(8)], [0u64; rq::QUERY_SIZE.div_ceil(8)]);
        let value = query_in(c.query, 0, &mut b0)?;
        let subject = if p.subject { Some(query_in(c.query, 1, &mut b1)?) } else { None };
        if !value.serves_fact(subject, p.value_type()) {
            return Err(e(err::POLICY));
        }
    }
    let (slot, _) = chain::clock()?;
    // At most `MAX_DEADLINE_SLOTS` ahead: every slot the request waits for then comes (K7).
    if c.deadline_slot <= slot || c.deadline_slot - slot > rq::MAX_DEADLINE_SLOTS {
        return Err(e(err::DEADLINE));
    }
    // Both fees and the builders' share of each, as this program computes them now; the shares are
    // stored, and `Settle` pays what is stored.
    let escrowed = rq::escrow_total(c.prover_fee, c.seat_fee).ok_or(ProgramError::ArithmeticOverflow)?;
    let dec = chain::dregg_decimals(mint)?;
    let nonce = c.nonce.to_le_bytes();
    let len = tail::len(n_queries) + c.template_bytes.len();
    let bump = create_pda(id, payer, req, &[REQUEST_SEED, requester.address().as_ref(), &nonce], len, id)?;
    let escrow_bump = create_pda(id, payer, escrow, &[ESCROW_SEED, req.address().as_ref()], chain::TOKEN_ACCOUNT_LEN, &chain::TOKEN_2022)?;
    chain::init_token_account(token, escrow, mint, req.address())?;
    chain::transfer(token, requester_token, mint, escrow, requester, escrowed, dec, &[])?;
    let mut r = req.try_borrow_mut()?;
    r[..8].copy_from_slice(&rq::MAGIC);
    r[rq::BUMP] = bump;
    r[rq::ESCROW_BUMP] = escrow_bump;
    r[rq::MODE] = c.mode;
    r[rq::REQUEST_SHAPE] = c.shape;
    r[rq::DISCLOSURE] = c.disclosure;
    wr(&mut r, rq::FACT_POLICY, &c.fact_policy)?;
    wr(&mut r, rq::NONCE, &nonce)?;
    wr(&mut r, rq::REQUESTER, requester.address().as_ref())?;
    wr(&mut r, rq::SEAT, seat.address().as_ref())?;
    wr(&mut r, rq::SPKI_SHA256, &c.spki_sha256)?;
    wr(&mut r, rq::SERVER_ID, &server_id)?;
    wr(&mut r, rq::TEMPLATE, &c.template)?;
    wr(&mut r, rq::CREATED_SLOT, &slot.to_le_bytes())?;
    wr(&mut r, rq::DEADLINE_SLOT, &c.deadline_slot.to_le_bytes())?;
    wr(&mut r, rq::PROVER_FEE, &c.prover_fee.to_le_bytes())?;
    wr(&mut r, rq::SEAT_FEE, &c.seat_fee.to_le_bytes())?;
    wr(&mut r, rq::BUILDER_ON_PROVER, &rq::builder_share(c.prover_fee).to_le_bytes())?;
    wr(&mut r, rq::BUILDER_ON_SEAT, &rq::builder_share(c.seat_fee).to_le_bytes())?;
    // Whose those shares are, fixed now: a later build's wallet does not redirect them (F3).
    wr(&mut r, rq::BUILDER_WALLET, chain::BUILDER_OWNER.as_ref())?;
    wr(&mut r, rq::PROVER, &c.prover)?;
    r[rq::PROVER_PAY] = c.prover_pay;
    r[rq::CHECK] = c.check;
    if c.mode == rq::MODE_SELF {
        // Claimed by its creator now: the commitment window is the time to the deadline.
        r[rq::STATE] = rq::CLAIMED;
        wr(&mut r, rq::SUBMITTER, requester.address().as_ref())?;
        wr(&mut r, rq::CLAIM_SLOT, &slot.to_le_bytes())?;
        wr(&mut r, rq::CLAIM_WINDOW, &(c.deadline_slot - slot).to_le_bytes())?;
    } else {
        r[rq::STATE] = rq::OPEN;
        wr(&mut r, rq::CLAIM_WINDOW, &c.claim_window.to_le_bytes())?;
    }
    wr(&mut r, rq::PAYER, payer.address().as_ref())?;
    wr(&mut r, rq::URL_LEN, &(c.url.len() as u16).to_le_bytes())?;
    wr(&mut r, rq::URL, c.url)?;
    wr(&mut r, rq::TEMPLATE_LEN, &(c.template_bytes.len() as u16).to_le_bytes())?;
    wr(&mut r, tail::len(n_queries), c.template_bytes)?;
    r[rq::N_QUERIES] = n_queries as u8;
    wr(&mut r, rq::RESULTS, &(tail::results(n_queries) as u32).to_le_bytes())?;
    wr(&mut r, tail::QUERY, c.query)
}

/// A request account of this program in a layout it knows (`rq::layout`: its own or a retired
/// one): its length is that layout's tail (the current tail less the heads' difference: the head
/// is append-only) plus the template's bytes it stores. Only `Settle`, `CloseBuffer` and
/// `CloseRequest` take a retired layout (review F2).
fn load_any(id: &Address, req: &AccountView) -> Result<rq::Layout, ProgramError> {
    if !req.owned_by(id) {
        return Err(STATE);
    }
    let r = req.try_borrow()?;
    let l = rq::layout(&r).ok_or(STATE)?;
    let n = usize::from(u16::from_le_bytes(arr(&r, rq::TEMPLATE_LEN)?));
    let q = tail::n_queries(&r).ok_or(STATE)?;
    if r.len() != tail::len(q) - l.shift() + n {
        return Err(STATE);
    }
    Ok(l)
}

/// A request account of this program's own layout ([`rq::CURRENT`]): what every instruction but
/// settlement and the closes serves.
fn load_request(id: &Address, req: &AccountView) -> ProgramResult {
    if !load_any(id, req)?.is_current() {
        return Err(STATE);
    }
    Ok(())
}

fn before_deadline(r: &[u8], slot: u64) -> ProgramResult {
    if slot > rd_u64(r, rq::DEADLINE_SLOT)? {
        return Err(e(err::DEADLINE));
    }
    Ok(())
}

/// A pool prover claims an open request before its deadline: it alone commits within the claim
/// window. Only the prover the request names, if it names one. Under the response check
/// ([`rq::CHECK_TAGS`]) the claim posts the prover's bond ([`rq::bond`]) into the escrow from
/// `prover_token`; otherwise it posts nothing.
///
/// A request whose claim lapsed with nothing sealed is open to a claim as it is: the claim reopens
/// it ([`reopen`], as `Settle` would) and takes it, in one instruction, returning the lapsed
/// claimant's bond to `lapsed_token` (a DREGG account of the lapsed claimant). A prover that wants
/// a lapsed request needs nobody to have reopened it first (review 2.1).
fn claim(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let (prover, req, bonding) = match a {
        [prover, req] => (prover, req, None),
        [prover, req, prover_token, escrow, mint, token, lapsed_token] => (prover, req, Some((prover_token, escrow, mint, token, lapsed_token))),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    signer(prover)?;
    load_request(id, req)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    let (slot, _) = chain::clock()?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    let (bond, lapsed_bond, parts) = {
        let mut r = req.try_borrow_mut()?;
        let lapsed = claim_lapsed(&r, slot)?;
        if r[rq::STATE] != rq::OPEN && !lapsed {
            return Err(e(err::WRONG_STATE));
        }
        before_deadline(&r, slot)?;
        let named = arr::<32>(&r, rq::PROVER)?;
        if named != [0; 32] && named != *prover.address().as_array() {
            return Err(e(err::NOT_NAMED));
        }
        // A pool request (only those are open or lapse) under the check takes a bond.
        let takes = rq::check(&r).ok_or(STATE)? & rq::CHECK_TAGS != 0;
        let bond = rq::bond(&r).ok_or(STATE)?;
        if let (true, Some((_, escrow, ..))) = (takes, &bonding) {
            check_escrow_at(id, &req_addr, &r, escrow)?;
        }
        let lapsed_bond = (lapsed && rq::bond_posted(&r).ok_or(STATE)?).then(|| arr::<32>(&r, rq::SUBMITTER)).transpose()?;
        if lapsed {
            reopen(&mut r)?;
        }
        r[rq::STATE] = rq::CLAIMED;
        wr(&mut r, rq::SUBMITTER, prover.address().as_ref())?;
        wr(&mut r, rq::CLAIM_SLOT, &slot.to_le_bytes())?;
        (takes.then_some(bond), lapsed_bond, request_signer_parts(&r)?)
    };
    let Some(bond) = bond else { return Ok(()) };
    let Some((prover_token, escrow, mint, token, lapsed_token)) = bonding else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let dec = chain::dregg_decimals(mint)?;
    // A zero bond (no seat fee) moves nothing back: the lapsed claimant needs no DREGG account for
    // it, as at `Settle`'s reopening, or a fresh key with none would hold up the replacement claim.
    if let Some(lapsed) = lapsed_bond.filter(|_| bond != 0) {
        chain::check_token_account(lapsed_token, &lapsed)?;
        let (requester, nonce, bump) = parts;
        let seeds = [Seed::from(REQUEST_SEED), Seed::from(&requester), Seed::from(&nonce), Seed::from(&bump)];
        chain::transfer(token, escrow, mint, lapsed_token, req, bond, dec, &[Signer::from(&seeds)])?;
    }
    chain::transfer(token, prover_token, mint, escrow, prover, bond, dec, &[])
}

/// A pool request claimed, with nothing sealed, whose claim window has ended before its deadline:
/// it reopens ([`reopen`]) at the next `Claim` or `Settle`.
fn claim_lapsed(r: &[u8], slot: u64) -> Result<bool, ProgramError> {
    Ok(r[rq::STATE] == rq::CLAIMED
        && r[rq::MODE] == rq::MODE_POOL
        && slot > rd_u64(r, rq::CLAIM_SLOT)?.saturating_add(rd_u64(r, rq::CLAIM_WINDOW)?)
        && slot <= rd_u64(r, rq::DEADLINE_SLOT)?)
}

/// Back to [`rq::OPEN`], with everything the lapsed claim and its `Commit` set cleared: the next
/// claimant commits afresh. A buffer the lapsed claimant began is an orphan its creator gets back
/// by `CloseBuffer` at once.
fn reopen(r: &mut [u8]) -> ProgramResult {
    r[rq::STATE] = rq::OPEN;
    wr(r, rq::SUBMITTER, &[0; 32])?;
    wr(r, rq::CLAIM_SLOT, &0u64.to_le_bytes())?;
    r[rq::ENGINE] = 0;
    for at in [rq::BUFFER, rq::STATEMENT_DIGEST, rq::SATS_COMMIT, rq::SID, rq::PAD, rq::PAD_COMMIT] {
        wr(r, at, &[0; 32])?;
    }
    wr(r, rq::BUFFER_LEN, &0u32.to_le_bytes())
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
fn check_statement(id: &Address, req: &AccountView, r: &[u8], seat: &[u8], s: &Statement, unix: i64) -> ProgramResult {
    let bad = || e(err::STATEMENT);
    // The statement is this request's, for this program and the cluster the seat's owner declared
    // at `CreateSeat` (the program has no other), with the prover's pad committed.
    s.check_chain_profile(id.as_array(), &arr(seat, st::GENESIS)?).map_err(|_| bad())?;
    if s.request_account != *req.address().as_array()
        || s.submitter != arr::<32>(r, rq::SUBMITTER)?
        || s.server_id != arr::<32>(r, rq::SERVER_ID)?
        || s.template != arr::<32>(r, rq::TEMPLATE)?
        || s.resp_commit != [0; 32]
    {
        return Err(bad());
    }
    // The session the statement describes is one the table of combinations has for this
    // request's policy (`combos::serve`): the function the seat admitted the session by at its
    // hello, so nothing is first refused here. A rule about the request's policy is `POLICY`; a
    // rule about the session by itself (one seat, the engines, the suite the program opens, the
    // prover holding the connection) is `STATEMENT`.
    let policy = combos::Request::read(r).ok_or(e(err::POLICY))?;
    let session = combos::Session::of_statement(s, policy.check).ok_or_else(bad)?;
    match combos::serve(&policy, &session) {
        Ok(()) => {}
        Err(rule) => {
            use combos::Rule::{CheckAsksServer, CheckNotRun, FactEngine, ShapeMismatch};
            let about_the_policy =
                matches!(rule, ShapeMismatch | FactEngine | CheckNotRun | CheckAsksServer) || matches!(rule.at(), combos::At::Create);
            return Err(if about_the_policy { e(err::POLICY) } else { bad() });
        }
    }
    let t = i64::try_from(s.time_unix).map_err(|_| bad())?;
    // The session ran recently. When it ran relative to the claim is not bound (design D7): a
    // prover choosing its moment, or running again, forges nothing.
    if (unix - t).abs() > STATEMENT_SKEW {
        return Err(e(err::STALE));
    }
    Ok(())
}

fn commit(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [submitter, req, seat, buffer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(submitter)?;
    load_request(id, req)?;
    check(seat, id, st::LEN, &st::MAGIC)?;
    if d.len() != STATEMENT_LEN + 4 {
        return Err(BAD);
    }
    let s = Statement::from_bytes(&d[..STATEMENT_LEN]).map_err(|_| e(err::STATEMENT))?;
    let buffer_len = u32::from_le_bytes(ix_arr(d, STATEMENT_LEN)?);
    if buffer_len < 22 || buffer_len > rq::MAX_BUFFER {
        return Err(e(err::BUFFER));
    }
    let (slot, unix) = chain::clock()?;
    {
        let r = req.try_borrow()?;
        // One commitment per request, under either engine: the seat's signatures name the
        // statement, which under chain order names no response, so the records sealed into this
        // buffer are the only ones a signature can ever open (see `ix::COMMIT`).
        if r[rq::STATE] != rq::CLAIMED || r[rq::SUBMITTER..rq::SUBMITTER + 32] != *submitter.address().as_array() || rd_u32(&r, rq::BUFFER_LEN)? != 0
        {
            return Err(e(err::WRONG_STATE));
        }
        if slot > rd_u64(&r, rq::CLAIM_SLOT)?.saturating_add(rd_u64(&r, rq::CLAIM_WINDOW)?) {
            return Err(e(err::WINDOW));
        }
        if r[rq::SEAT..rq::SEAT + 32] != *seat.address().as_array() {
            return Err(STATE);
        }
        before_deadline(&r, slot)?;
        check_statement(id, req, &r, &seat.try_borrow()?, &s, unix)?;
    }
    let digest = s.digest(&SolKeccak);
    // The buffer the response is uploaded into: a fresh account of the program (the submitter
    // created it, its rent the submitter's, back at `CloseBuffer`), which this request claims by
    // writing its address at its head. Only the one at `create_with_seed(submitter,
    // buffer_seed(request), program)`: a buffer made for another request, or by another key, is
    // not this request's to claim (its rent would go to this request's submitter).
    let seed = rq::buffer_seed(req.address().as_array());
    let expected = SolSha.hashv(&[submitter.address().as_ref(), &seed, id.as_ref()]);
    if *buffer.address().as_array() != expected || !buffer.owned_by(id) || buffer.data_len() != rq::BUFFER_HEAD + buffer_len as usize {
        return Err(e(err::BUFFER));
    }
    {
        let mut b = buffer.try_borrow_mut()?;
        if b.iter().any(|x| *x != 0) {
            return Err(e(err::BUFFER));
        }
        b[..32].copy_from_slice(req.address().as_ref());
    }
    let mut r = req.try_borrow_mut()?;
    r[rq::ENGINE] = s.engine;
    wr(&mut r, rq::BUFFER, buffer.address().as_ref())?;
    wr(&mut r, rq::STATEMENT_DIGEST, &digest)?;
    wr(&mut r, rq::SATS_COMMIT, &s.sats_commit)?;
    wr(&mut r, rq::SID, &s.sid)?;
    // The pad itself comes at `Seal`, once the response is fixed.
    wr(&mut r, rq::PAD_COMMIT, &s.pad_commit)?;
    wr(&mut r, rq::BUFFER_LEN, &buffer_len.to_le_bytes())
}

/// The request's buffer account: the one `Commit` recorded, still the program's, its head this
/// request.
fn check_buffer(id: &Address, req: &Address, r: &[u8], buffer: &AccountView) -> ProgramResult {
    if r[rq::BUFFER..rq::BUFFER + 32] != *buffer.address().as_array()
        || !buffer.owned_by(id)
        || buffer.data_len() != rq::BUFFER_HEAD + rd_u32(r, rq::BUFFER_LEN)? as usize
        || buffer.try_borrow()?[..32] != *req.as_array()
    {
        return Err(STATE);
    }
    Ok(())
}

/// The submitter writes `bytes` at `offset` into the buffer, before `Seal`.
fn write(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [submitter, req, buffer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(submitter)?;
    load_request(id, req)?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    let offset = u32::from_le_bytes(ix_arr(d, 0)?) as usize;
    let bytes = &d[4..];
    {
        let r = req.try_borrow()?;
        if r[rq::STATE] != rq::CLAIMED || r[rq::SEALED] != 0 || r[rq::SUBMITTER..rq::SUBMITTER + 32] != *submitter.address().as_array() {
            return Err(e(err::WRONG_STATE));
        }
        check_buffer(id, &req_addr, &r, buffer)?;
    }
    let mut b = buffer.try_borrow_mut()?;
    let records = &mut b[rq::BUFFER_HEAD..];
    let end = offset.checked_add(bytes.len()).filter(|e| *e <= records.len()).ok_or(e(err::BUFFER))?;
    records[offset..end].copy_from_slice(bytes);
    Ok(())
}

/// The submitter seals the buffer: whole records with application-data headers, then
/// `R = Keccak-256(buffer)` and the record count are the commitment the seat releases on, and the
/// prover's pad is posted. `R` must be the one the submitter names in the instruction: the writes
/// went through an RPC endpoint that may report one landed that did not, and a buffer missing one
/// would otherwise be sealed, released and opened to a bad tag, under the response check FAULTED
/// against a prover that committed nothing its check refused ([`err::RESPONSE`]).
///
/// The pad comes here and not at `Commit`: the seat holds `SATS_0 xor pad`, so with the pad
/// public before `R` is fixed, the seat would hold the secret and could seal records of its own
/// for a party on the prover's path. A `Seal` that is included but fails (past the window or the
/// deadline, a buffer that is not whole records) publishes its pad all the same (review K4): what
/// keeps that harmless is that only the submitter writes the buffer, with the records it received
/// before its pad left it (they are its session's, written at the commitment), so the records
/// sealed later are the same; a submitter that seals records the seat made is a prover colluding
/// with the seat, against which nothing here stands. A pad that does not open the statement's
/// commitment is the prover's fault and lands nothing (sol-review-3 H1). Under a fact no pad is ever posted (with it,
/// the seat's `SATS_0 xor pad` would give the secret, and the seat would read the response the
/// fact keeps from it): both fields zero.
///
/// Strictly before the deadline slot: a seat refuses a commitment at the deadline, so a seal there
/// would be a commitment nobody releases.
fn seal(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [submitter, req, buffer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(submitter)?;
    load_request(id, req)?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    if d.len() != 96 {
        return Err(BAD);
    }
    let pad: [u8; 32] = ix_arr(d, 0)?;
    let salt: [u8; 32] = ix_arr(d, 32)?;
    let want: [u8; 32] = ix_arr(d, 64)?;
    let (slot, _) = chain::clock()?;
    let mut r = req.try_borrow_mut()?;
    if r[rq::STATE] != rq::CLAIMED
        || r[rq::SEALED] != 0
        || rd_u32(&r, rq::BUFFER_LEN)? == 0
        || r[rq::SUBMITTER..rq::SUBMITTER + 32] != *submitter.address().as_array()
    {
        return Err(e(err::WRONG_STATE));
    }
    if slot > rd_u64(&r, rq::CLAIM_SLOT)?.saturating_add(rd_u64(&r, rq::CLAIM_WINDOW)?) {
        return Err(e(err::WINDOW));
    }
    if slot >= rd_u64(&r, rq::DEADLINE_SLOT)? {
        return Err(e(err::DEADLINE));
    }
    if r[rq::DISCLOSURE] == rq::DISCLOSE_FACT {
        if pad != [0; 32] || salt != [0; 32] {
            return Err(e(err::PAD));
        }
    } else if digest::pad_commitment(&SolKeccak, &pad, &salt) != arr::<32>(&r, rq::PAD_COMMIT)? {
        return Err(e(err::PAD));
    }
    check_buffer(id, &req_addr, &r, buffer)?;
    let (n_records, resp) = {
        let b = buffer.try_borrow()?;
        let records = &b[rq::BUFFER_HEAD..];
        (pqtlsn_sol_wire::records::tile(records).ok_or(e(err::BUFFER))?, SolKeccak.hashv(&[records]))
    };
    if resp != want {
        return Err(e(err::RESPONSE));
    }
    wr(&mut r, rq::RESP_COMMIT, &resp)?;
    wr(&mut r, rq::N_RECORDS, &n_records.to_le_bytes())?;
    wr(&mut r, rq::COMMIT_SLOT, &slot.to_le_bytes())?;
    wr(&mut r, rq::PAD, &pad)?;
    r[rq::SEALED] = 1;
    r[rq::STATE] = rq::COMMITTED;
    Ok(())
}

/// The last slot the seat's release can land: the deadline, or the end of the release window
/// after the commitment if that is later ([`rq::release_end`]).
fn before_release_end(r: &[u8], slot: u64) -> ProgramResult {
    if slot > rq::release_end(rd_u64(r, rq::DEADLINE_SLOT)?, rd_u64(r, rq::COMMIT_SLOT)?) {
        return Err(e(err::DEADLINE));
    }
    Ok(())
}

/// The seat releases its masked secret, `SATS_0 xor pad`. The signature is over the commitment
/// stored now (statement digest, response commitment, record count) and the masked secret, so it
/// is worth nothing for any other commitment; the leaf is marked used. Taken once, before the
/// release window ends, and only if the masked secret xor the pad the prover posted is the secret
/// the statement commits to: the request is then released, and its open state keyed. A seat
/// whose release is not that secret lands nothing, and the request expires with the seat silent.
/// So does an attested seat whose registration has lapsed ([`attestation_counts`]).
fn release(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, req, seat] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    load_request(id, req)?;
    check(seat, id, st::LEN, &st::MAGIC)?;
    if d.len() != MASKED_LEN + jorts::SIG_LEN {
        return Err(BAD);
    }
    let masked: [u8; MASKED_LEN] = ix_arr(d, 0)?;
    let sig = &d[MASKED_LEN..];
    let (slot, unix) = chain::clock()?;
    let msg = {
        let r = req.try_borrow()?;
        if r[rq::STATE] != rq::COMMITTED {
            return Err(e(err::WRONG_STATE));
        }
        if r[rq::SEAT..rq::SEAT + 32] != *seat.address().as_array() {
            return Err(STATE);
        }
        // A request that discloses only a fact never has its secret released.
        if r[rq::DISCLOSURE] != rq::DISCLOSE_FULL {
            return Err(e(err::POLICY));
        }
        before_release_end(&r, slot)?;
        SeatRelease {
            program_id: *id.as_array(),
            request: *req.address().as_array(),
            statement_digest: arr(&r, rq::STATEMENT_DIGEST)?,
            resp_commit: arr(&r, rq::RESP_COMMIT)?,
            n_records: rd_u32(&r, rq::N_RECORDS)?,
            masked,
        }
        .digest(&SolKeccak)
    };
    let mut r = req.try_borrow_mut()?;
    let secret = release::open(&SolKeccak, &masked, &arr(&r, rq::PAD)?, &arr(&r, rq::SATS_COMMIT)?).ok_or(e(err::SATS))?;
    {
        let mut s = seat.try_borrow_mut()?;
        seat_live(&s, slot)?;
        attestation_counts(&s, unix)?;
        sign_once(&mut s, &msg, sig, true)?;
    }
    r[rq::STATE] = rq::RELEASED;
    let t = tail_mut(&mut r)?;
    let mut x = t.readers;
    t.open.reveal(&SolSha, &mut x, &secret);
    Ok(())
}

/// A request account split from one borrow of its data: the head (where query 0's result goes),
/// the queries with their extractors, the open state, and the result rows of queries `1..`.
struct Tail<'a> {
    head: &'a mut [u8],
    readers: Readers<'a>,
    open: &'a mut OpenState,
    rows: &'a mut [u8],
}

fn tail_mut(r: &mut [u8]) -> Result<Tail<'_>, ProgramError> {
    let n = tail::n_queries(r).ok_or(STATE)?;
    let (head, rest) = r.split_at_mut(rq::HEAD_LEN);
    let (queries, rest) = rest.split_at_mut(tail::open(n) - rq::HEAD_LEN);
    let (open, rest) = rest.split_at_mut(core::mem::size_of::<OpenState>());
    let (ext, rest) = rest.split_at_mut(n * tail::EXT);
    let (spec, rest) = rest.split_at_mut(n * tail::EXT);
    let rows = rest.get_mut(..(n - 1) * rq::RESULT_ROW_LEN).ok_or(STATE)?;
    let queries: &[u8] = queries;
    Ok(Tail {
        head,
        readers: Readers {
            queries: pod_slice::<Query>(queries, n)?,
            ext: pod_slice_mut::<Extractor>(ext, n)?,
            spec: pod_slice_mut::<Extractor>(spec, n)?,
        },
        open: pod_mut(open)?,
        rows,
    })
}

/// Query `k`'s result: query 0's in the head, the others' in the rows.
fn put_result(head: &mut [u8], rows: &mut [u8], k: usize, res: &QueryResult<'_>) {
    let v = &res.value[..res.value.len().min(128)];
    if k == 0 {
        head[rq::RESULT_KIND] = res.kind;
        head[rq::RESULT_LEN] = v.len() as u8;
        head[rq::RESULT_VALUE..rq::RESULT_VALUE + v.len()].copy_from_slice(v);
    } else {
        let row = &mut rows[(k - 1) * rq::RESULT_ROW_LEN..k * rq::RESULT_ROW_LEN];
        row[..4].copy_from_slice(&res.code.to_le_bytes());
        row[4] = res.kind;
        row[5] = v.len() as u8;
        row[8..8 + v.len()].copy_from_slice(v);
    }
}

/// Anyone, once the secret is out: open the next `budget` bytes of the sealed buffer. Every call
/// advances, and opening concludes for every buffer `Seal` took (`tests/open_concludes.rs`), so a
/// RELEASED request always reaches an outcome `Settle` pays.
fn open(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, req, buffer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    load_request(id, req)?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    if d.len() != 4 {
        return Err(BAD);
    }
    let budget = u32::from_le_bytes(ix_arr(d, 0)?);
    let (slot, _) = chain::clock()?;
    let mut r = req.try_borrow_mut()?;
    // A released request settled unopened (after `OPEN_GRACE`) stays so: its fees are paid out.
    if r[rq::STATE] != rq::RELEASED || r[rq::SETTLED] != 0 {
        return Err(e(err::WRONG_STATE));
    }
    check_buffer(id, &req_addr, &r, buffer)?;
    let n_records = rd_u32(&r, rq::N_RECORDS)?;
    let check = r[rq::CHECK];
    let progress = {
        let b = buffer.try_borrow()?;
        let Tail { head, mut readers, open, rows } = tail_mut(&mut r)?;
        open.open(&SolSha, &mut readers, &b[rq::BUFFER_HEAD..], n_records, budget, check, |k, res| put_result(head, rows, k, &res))
            .map_err(open_err)?
    };
    match progress {
        Progress::More => Ok(()),
        Progress::Done(outcome) => conclude(&mut r, outcome, slot),
    }
}

fn open_err(x: OpenError) -> ProgramError {
    let _ = x;
    e(err::OPEN)
}

fn conclude(r: &mut [u8], outcome: Outcome, slot: u64) -> ProgramResult {
    wr(r, rq::RESULT_SLOT, &slot.to_le_bytes())?;
    match outcome {
        // Each query's result is already in place (`put_result`).
        Outcome::Fulfilled { date_unix } => {
            r[rq::STATE] = rq::FULFILLED;
            wr(r, rq::RESULT_CODE, &0u32.to_le_bytes())?;
            wr(r, rq::RESULT_DATE, &date_unix.to_le_bytes())
        }
        // Under a tail the prover sends the request's last records itself, so it can withhold
        // them and have the server time out: a 408 is then nobody's answer.
        Outcome::Unanswered { status: 408, .. } if r[rq::REQUEST_SHAPE] != rq::SHAPE_JOINT => {
            r[rq::STATE] = rq::NO_ANSWER;
            wr(r, rq::RESULT_CODE, &(crate::open::no_answer::STATUS | 408).to_le_bytes())
        }
        // The server's `Date` too (I3): an authenticated "as of then, no such value".
        Outcome::Unanswered { code, query, date_unix, status: _ } => {
            r[rq::STATE] = rq::UNANSWERED;
            r[rq::RESULT_QUERY] = query;
            wr(r, rq::RESULT_DATE, &date_unix.to_le_bytes())?;
            wr(r, rq::RESULT_CODE, &code.to_le_bytes())
        }
        Outcome::NoAnswer(code) => {
            r[rq::STATE] = rq::NO_ANSWER;
            wr(r, rq::RESULT_CODE, &code.to_le_bytes())
        }
        // Under the response check: a committed record the submitter's commit rule refuses.
        Outcome::Faulted(code) => {
            r[rq::STATE] = rq::FAULTED;
            wr(r, rq::RESULT_CODE, &code.to_le_bytes())
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Settlement.

/// Pay out the escrow for the request's outcome once nothing can change it, or reopen a pool
/// request whose claim lapsed. No escrowed amount goes from one party to another unless only that
/// party's deviation reaches the outcome (design §1, §2.4):
///
/// | outcome | prover fee | seat fee | prover's bond |
/// |---|---|---|---|
/// | [`rq::FULFILLED`] | prover | seat | prover |
/// | [`rq::UNANSWERED`] under [`rq::PAY_ON_ANSWER`] | prover | seat | prover |
/// | [`rq::UNANSWERED`] under [`rq::PAY_ON_MATCH`] | requester | seat | prover |
/// | [`rq::NO_ANSWER`] under [`rq::CHECK_TAGS`] | requester | seat | prover |
/// | [`rq::NO_ANSWER`] without it | requester | **requester** | prover |
/// | [`rq::FAULTED`] | requester | seat | **requester** |
/// | [`rq::RELEASED`], unopened after [`rq::OPEN_GRACE`] | requester | seat | prover |
/// | [`rq::EXPIRED_SEAT_SILENT`], [`rq::EXPIRED_FACT_UNPOSTED`] | requester | requester | prover |
/// | [`rq::EXPIRED_UNCOMMITTED`], [`rq::EXPIRED_RETIRED_LAYOUT`] | requester | requester | prover |
/// | a lapsed claim, reopened | (escrowed) | (escrowed) | prover |
///
/// The seat is paid whenever its release landed: that is its work, and the chain sees it; except
/// NO_ANSWER without the response check, the outcome the chain cannot attribute among the server,
/// the path and the seat (a seat that inputs a wrong transcript hash makes every key wrong and the
/// server alert, and the honest prover, unable to check, commits it), so nobody is paid from it. A
/// requester that wants seats paid for a server's own failures chooses [`rq::CHECK_TAGS`], under
/// which a spoiled key never reaches a commitment. A request of a [`rq::RETIRED`] layout settles as
/// its own build did (the seat paid). Which unmatched answers pay the prover is the requester's
/// choice at creation ([`rq::PROVER_PAY`]).
///
/// The bond ([`rq::bond`]: the seat fee and its builders' share) is posted only by a pool prover
/// at `Claim` of a request under [`rq::CHECK_TAGS`], and goes to the requester only on
/// [`rq::FAULTED`], which nobody but the submitter can reach: the requester is then made whole,
/// having paid the seat for a release the prover's commitment wasted. On every other outcome it
/// returns to the prover with the prover fee's account ([`chain::check_token_account`] of the
/// submitter), a lapsed claim's as the request reopens. A self-proving requester posts no bond:
/// a [`rq::FAULTED`] request of its own pays as [`rq::NO_ANSWER`] does.
///
/// Each fee's builders' share ([`rq::BUILDER_ON_PROVER`], [`rq::BUILDER_ON_SEAT`], as stored at
/// creation) goes to the builders when that fee goes to its worker, and to the requester when the
/// fee does: on an outcome where nobody is paid, the builders are not either. The builders'
/// account must be the derived one; if it no longer takes a plain transfer (its owner closed it
/// or changed it), its share goes to the requester, so it never holds a settlement up. Every unit
/// escrowed is paid out or stays in the escrow for the requester: the requester's part is what is
/// left.
///
/// The requester's part is paid only if `requester_token` is a DREGG account of the requester's
/// that takes a plain transfer ([`chain::account_takes`]); with nothing owed it is not read at
/// all. Otherwise the part stays in the escrow, and `CloseRequest` delivers it (whatever the
/// escrow holds goes to the requester): a requester that closed or changed its token account
/// delays only its own refund, never the workers' fees (review 3.4).
///
/// A concluded request was concluded by the seat's release, so it settles at once and the seat's
/// owner is paid. A [`rq::RELEASED`] request waits for anyone to open its sealed buffer to the
/// end, until [`rq::OPEN_GRACE`] past its release end: then it settles unopened, the seat paid for
/// its release, the prover fee back to the requester (no outcome was reached, and anyone, the
/// prover included, could have opened it).
///
/// A pool request still claimed when its claim window ends with nothing sealed, before its
/// deadline, reopens ([`reopen`]; a `Claim` does the same itself).
///
/// The seat may have closed since (`CloseSeat`): its tombstone keeps the owner, who is paid for a
/// release that landed before the close.
///
/// A request of a retired layout ([`rq::RETIRED`], funded before an upgrade past it) settles too,
/// with the fields its layout lacks at their defaults (`rq::prover_pay`, `rq::u64_or_zero`; with
/// no stored builders' wallet, the build's). No other instruction serves it, so nothing it waits
/// for can come: one still open, claimed or committed settles at once as
/// [`rq::EXPIRED_RETIRED_LAYOUT`] (everything back to the requester, the seat not logged), one
/// released settles at once unopened (the seat paid for its release), a concluded one by its
/// outcome.
fn settle(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [req, escrow, seat, prover_token, requester_token, owner_token, mint, token, builder_token] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !d.is_empty() {
        return Err(BAD);
    }
    let layout = load_any(id, req)?;
    let retired = !layout.is_current();
    let owner = seat_owner(id, seat)?;
    // The wallet the request escrowed the builders' shares for (F3); in a layout without one, the
    // build's, as that layout paid.
    let wallet = rq::builder_wallet(&req.try_borrow()?).ok_or(STATE)?.unwrap_or(*chain::BUILDER_OWNER.as_array());
    if builder_token.address() != &chain::builder_address(&wallet) {
        return Err(e(err::BUILDER));
    }
    let dec = chain::dregg_decimals(mint)?;
    let (slot, _) = chain::clock()?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    let (state, expired, fees, bond, prover_pay, checked, submitter, requester, nonce, bump) = {
        let mut r = req.try_borrow_mut()?;
        if r[rq::SETTLED] != 0 {
            return Err(e(err::WRONG_STATE));
        }
        if r[rq::SEAT..rq::SEAT + 32] != *seat.address().as_array() {
            return Err(STATE);
        }
        check_escrow_at(id, &req_addr, &r, escrow)?;
        // What the escrow holds of the claimant's: read before anything below changes it.
        let bond = if rq::bond_posted(&r).ok_or(STATE)? { rq::bond(&r).ok_or(STATE)? } else { 0 };
        if !retired && claim_lapsed(&r, slot)? {
            // Nothing is paid but the lapsed claimant's bond, back: the request waits for another
            // prover.
            let lapsed = arr::<32>(&r, rq::SUBMITTER)?;
            reopen(&mut r)?;
            if bond == 0 {
                return Ok(());
            }
            let (requester, nonce, bump) = request_signer_parts(&r)?;
            drop(r);
            chain::check_token_account(prover_token, &lapsed)?;
            let seeds = [Seed::from(REQUEST_SEED), Seed::from(&requester), Seed::from(&nonce), Seed::from(&bump)];
            return chain::transfer(token, escrow, mint, prover_token, req, bond, dec, &[Signer::from(&seeds)]);
        }
        let deadline = rd_u64(&r, rq::DEADLINE_SLOT)?;
        let commit = rd_u64(&r, rq::COMMIT_SLOT)?;
        let submitter = arr::<32>(&r, rq::SUBMITTER)?;
        let mut state = r[rq::STATE];
        let mut expired = 0;
        match state {
            // Nothing serves it any more: no claim, commitment, release or opening can come.
            rq::OPEN | rq::CLAIMED | rq::COMMITTED if retired => expired = rq::EXPIRED_RETIRED_LAYOUT,
            rq::RELEASED if retired => {}
            rq::OPEN | rq::CLAIMED => {
                if slot <= deadline {
                    return Err(e(err::TOO_EARLY));
                }
                expired = rq::EXPIRED_UNCOMMITTED;
            }
            rq::COMMITTED => {
                if slot <= rq::release_end(deadline, commit) {
                    return Err(e(err::TOO_EARLY));
                }
                // Under a fact the seat signs only what the submitter posted: with nothing posted,
                // the seat was not silent.
                expired = if r[rq::DISCLOSURE] == rq::DISCLOSE_FACT && r[rq::FACT_POSTED] == 0 {
                    rq::EXPIRED_FACT_UNPOSTED
                } else {
                    rq::EXPIRED_SEAT_SILENT
                };
            }
            // Released: anyone opens the sealed buffer to its conclusion first, for a grace.
            rq::RELEASED => {
                if slot <= rq::release_end(deadline, commit).saturating_add(rq::OPEN_GRACE) {
                    return Err(e(err::TOO_EARLY));
                }
            }
            // Concluded, by the seat's release: nothing can change.
            _ => {}
        }
        if expired != 0 {
            state = rq::EXPIRED;
            r[rq::STATE] = state;
            wr(&mut r, rq::RESULT_CODE, &expired.to_le_bytes())?;
        }
        r[rq::SETTLED] = 1;
        wr(&mut r, rq::SETTLE_SLOT, &slot.to_le_bytes())?;
        let (requester, nonce, bump) = request_signer_parts(&r)?;
        let share = |at| rq::u64_or_zero(&r, at).ok_or(STATE);
        let fees = [rd_u64(&r, rq::PROVER_FEE)?, rd_u64(&r, rq::SEAT_FEE)?, share(rq::BUILDER_ON_PROVER)?, share(rq::BUILDER_ON_SEAT)?];
        let checked = rq::check(&r).ok_or(STATE)? & rq::CHECK_TAGS != 0;
        (state, expired, fees, bond, rq::prover_pay(&r).ok_or(STATE)?, checked, submitter, requester, nonce, bump)
    };
    let seeds = [Seed::from(REQUEST_SEED), Seed::from(&requester), Seed::from(&nonce), Seed::from(&bump)];
    let sg = [Signer::from(&seeds)];
    let pay = |to: &AccountView, amount: u64| if amount == 0 { Ok(()) } else { chain::transfer(token, escrow, mint, to, req, amount, dec, &sg) };
    if expired == rq::EXPIRED_SEAT_SILENT {
        silent_event(&req_addr, seat.address());
    }
    let [prover_fee, seat_fee, builder_on_prover, builder_on_seat] = fees;
    let prover_paid = state == rq::FULFILLED || (state == rq::UNANSWERED && prover_pay == rq::PAY_ON_ANSWER);
    // Every concluded outcome, and a released request settled unopened, was reached by the seat's
    // release; NO_ANSWER without the check pays nobody (the table above).
    let seat_paid = expired == 0 && (state != rq::NO_ANSWER || checked || retired);
    // The bond back to the prover on every outcome but a fault; on a fault it is the requester's.
    let bond_back = if state == rq::FAULTED { 0 } else { bond };
    let to_prover = (if prover_paid { prover_fee } else { 0 }).checked_add(bond_back).ok_or(ProgramError::ArithmeticOverflow)?;
    let to_seat = if seat_paid { seat_fee } else { 0 };
    let funded = prover_fee.checked_add(seat_fee).and_then(|f| f.checked_add(builder_on_prover)?.checked_add(builder_on_seat)?.checked_add(bond));
    let funded = funded.ok_or(ProgramError::ArithmeticOverflow)?;
    // At most `builder_on_prover + builder_on_seat`, which `funded` bounds.
    let builders_earned = (if prover_paid { builder_on_prover } else { 0 }) + (if seat_paid { builder_on_seat } else { 0 });
    let to_builder = if builders_earned > 0 && chain::account_takes(builder_token, &wallet)? { builders_earned } else { 0 };
    // Each part is at most its own terms of `funded`.
    let to_requester = funded - to_prover - to_seat - to_builder;
    if to_builder > 0 {
        pay(builder_token, to_builder)?;
    }
    if to_prover > 0 {
        chain::check_token_account(prover_token, &submitter)?;
        pay(prover_token, to_prover)?;
    }
    if to_seat > 0 {
        chain::check_token_account(owner_token, &owner)?;
        pay(owner_token, to_seat)?;
    }
    // Otherwise it stays in the escrow, for `CloseRequest`.
    if to_requester > 0 && chain::account_takes(requester_token, &requester)? {
        pay(requester_token, to_requester)?;
    }
    Ok(())
}

/// The owner of the request's seat, live ([`st::MAGIC`]), retired ([`st::RETIRED_MAGIC`]: it
/// released before the layout that names the link key) or closed ([`st::CLOSED_MAGIC`], whose
/// tombstone keeps it).
fn seat_owner(id: &Address, seat: &AccountView) -> Result<[u8; 32], ProgramError> {
    if check(seat, id, st::LEN, &st::MAGIC).is_ok() || check(seat, id, st::RETIRED_LEN, &st::RETIRED_MAGIC).is_ok() {
        return arr(&seat.try_borrow()?, st::OWNER);
    }
    check(seat, id, st::CLOSED_LEN, &st::CLOSED_MAGIC)?;
    arr(&seat.try_borrow()?, st::CLOSED_OWNER)
}

/// Log the seat that had not released when the request expired as its:
/// `[pqtlsn/silent, request (32), seat (32)]`.
fn silent_event(req: &Address, seat: &Address) {
    let parts: [&[u8]; 3] = [SILENT_EVENT, req.as_ref(), seat.as_ref()];
    chain::log_data(&parts);
}

/// Tag of the event [`silent_event`] logs.
pub const SILENT_EVENT: &[u8] = b"pqtlsn/silent";

/// Anyone: a buffer's rent back to the key that made it (see `ix::CLOSE_BUFFER`).
fn close_buffer(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [req, buffer, submitter] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !d.is_empty() {
        return Err(BAD);
    }
    // The rent goes only to the key that made the buffer for this request: its address is
    // `create_with_seed(submitter, buffer_seed(request), program)`.
    let seed = rq::buffer_seed(req.address().as_array());
    if !buffer.owned_by(id)
        || *buffer.address().as_array() != SolSha.hashv(&[submitter.address().as_ref(), &seed, id.as_ref()])
        || buffer.data_len() < rq::BUFFER_HEAD
    {
        return Err(STATE);
    }
    let head = arr::<32>(&buffer.try_borrow()?, 0)?;
    if head != *req.address().as_array() && head != [0; 32] {
        return Err(STATE);
    }
    // The request's own buffer waits for settlement. Any other is an orphan, closed at once: made
    // and never committed, or the upload of a claim that lapsed unsealed (`Settle` reopened the
    // request), or one whose request is gone. A request of a retired layout too (review F2).
    if load_any(id, req).is_ok() {
        let mut r = req.try_borrow_mut()?;
        if r[rq::BUFFER..rq::BUFFER + 32] == *buffer.address().as_array() {
            if r[rq::SETTLED] == 0 || rd_u32(&r, rq::BUFFER_LEN)? == 0 {
                return Err(e(err::WRONG_STATE));
            }
            wr(&mut r, rq::BUFFER_LEN, &0u32.to_le_bytes())?;
        }
    }
    close_into(buffer, submitter)
}

/// After settlement, by the requester at once (`closer` the requester, signing; a consumer
/// program signs by CPI), or by anyone after [`rq::CLOSE_GRACE`]: whatever the escrow still holds
/// (anyone may send it tokens) goes to the requester's token account (sol-review F8d), then the
/// escrow and the request close, their rent to whoever paid it at creation. The grace leaves the
/// account to whoever reads it after settlement (a consumer's record of the answer, an escrow's
/// submission) before a stranger may take it away.
fn close_request(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [closer, req, escrow, requester_token, mint, token, payer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    // Any layout this build knows, a retired one included (review F2).
    load_any(id, req)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    let (slot, _) = chain::clock()?;
    let (r_req, nonce, bump) = {
        let r = req.try_borrow()?;
        if r[rq::SETTLED] == 0 {
            return Err(e(err::WRONG_STATE));
        }
        let by_requester = closer.is_signer() && r[rq::REQUESTER..rq::REQUESTER + 32] == *closer.address().as_array();
        if !by_requester && slot <= rd_u64(&r, rq::SETTLE_SLOT)?.saturating_add(rq::CLOSE_GRACE) {
            return Err(e(err::TOO_EARLY));
        }
        if r[rq::PAYER..rq::PAYER + 32] != *payer.address().as_array() {
            return Err(STATE);
        }
        // The response buffer first (`CloseBuffer`: its rent is the submitter's).
        if rd_u32(&r, rq::BUFFER_LEN)? != 0 {
            return Err(e(err::IN_USE));
        }
        check_escrow(id, req, &r, escrow)?;
        request_signer_parts(&r)?
    };
    let seeds = [Seed::from(REQUEST_SEED), Seed::from(&r_req), Seed::from(&nonce), Seed::from(&bump)];
    let residue = rd_u64(&escrow.try_borrow()?, 64)?;
    if residue > 0 {
        chain::check_token_account(requester_token, &r_req)?;
        let dec = chain::dregg_decimals(mint)?;
        chain::transfer(token, escrow, mint, requester_token, req, residue, dec, &[Signer::from(&seeds)])?;
    }
    chain::close_token_account(token, escrow, payer, req, &[Signer::from(&seeds)])?;
    close_into(req, payer)
}

// ---------------------------------------------------------------------------------------------
// Closing what is no longer used: rent back to whoever paid it.

/// The owner closes its seat, whenever it chooses: nothing anyone else created holds it up (review
/// 2.3). The account shrinks to the [`st::CLOSED_MAGIC`] tombstone and the owner, the rest of its
/// rent back to the owner. A request naming the seat is never released after this (its seat is no
/// longer a seat), so it expires as any unreleased request does and returns its escrow to its
/// requester; one the seat released before the close settles as usual, its seat fee to the owner the
/// tombstone keeps.
fn close_seat(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [owner, seat] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(owner)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    // A retired seat closes as a live one does: its owner's rent is not held by a layout change.
    if check(seat, id, st::RETIRED_LEN, &st::RETIRED_MAGIC).is_err() {
        check(seat, id, st::LEN, &st::MAGIC)?;
    }
    if seat.try_borrow()?[st::OWNER..st::OWNER + 32] != *owner.address().as_array() {
        return Err(SIGNER);
    }
    // A tombstone, not a close: the address stays taken, so no seat is ever made at it again.
    seat.resize(st::CLOSED_LEN)?;
    {
        let mut s = seat.try_borrow_mut()?;
        s[..8].copy_from_slice(&st::CLOSED_MAGIC);
        s[st::CLOSED_OWNER..st::CLOSED_OWNER + 32].copy_from_slice(owner.address().as_ref());
    }
    let keep = Rent::get()?.try_minimum_balance(st::CLOSED_LEN)?;
    let back = seat.lamports().checked_sub(keep).ok_or(STATE)?;
    seat.set_lamports(keep);
    owner.set_lamports(owner.lamports().checked_add(back).ok_or(ProgramError::ArithmeticOverflow)?);
    Ok(())
}
