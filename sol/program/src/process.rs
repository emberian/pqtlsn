//! The instructions. Layouts: `pqtlsn_sol_wire::{account, ix}`; the request account's tail past
//! `account::request::HEAD_LEN` is [`tail`].

use crate::chain::{self, SolKeccak, SolSha};
use crate::open::{OpenError, OpenState, Outcome, Progress, Put, QueryResult, Readers};
use crate::tail;
use pqtlsn_sol_token as dregg;

#[path = "attest.rs"]
mod attest;
use pinocchio::sysvars::{rent::Rent, Sysvar};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pqtlsn_sbf_crypto::hkdf::Sha256 as _;
use pqtlsn_sol_extract::{Extractor, Query};
use pqtlsn_sol_wire::account::{payout, request as rq, seat as st, *};
use pqtlsn_sol_wire::policy::{self, Refusal};
use pqtlsn_sol_wire::release::{self, Endorsement, MASKED_LEN, TOKEN_LEN};
use pqtlsn_sol_wire::{attest as wa, context, ix, jorts};
use pqtlsn_wire::statement::{Release, Shared, Statement, ENGINE_AUTHENTICATED, SHARED_LEN};
use pqtlsn_wire::table::{self, Session};
use pqtlsn_wire::{digest, Keccak};

const BAD: ProgramError = ProgramError::InvalidInstructionData;
const STATE: ProgramError = ProgramError::InvalidAccountData;
const SIGNER: ProgramError = ProgramError::MissingRequiredSignature;

/// Custom error codes (`ProgramError::Custom`).
pub mod err {
    pub const WRONG_STATE: u32 = 1;
    pub const DEADLINE: u32 = 2;
    pub const STATEMENT: u32 = 3;
    // 4 (an engine the chain path does not take) is retired and not reused: the engine is one of
    // the session rules of the two tables (`pqtlsn_sol_wire::policy::serve`), refused as
    // `STATEMENT`.
    /// A Jorts signature that does not verify under the seat's current key: at `Commit` the
    /// endorsement in the buffer, over this request, seat, statement and release lock
    /// (`release::Endorsement`); at `RotateSeatRoot` the rotation.
    pub const SIGNATURE: u32 = 5;
    /// The signature's leaf was taken by a `Commit` before.
    pub const LEAF_USED: u32 = 6;
    // 7 retired (a second release by a seat: the release concludes the request).
    // 8 retired (a reconstruction naming other than `t` shares).
    /// The seat's masked secret, xor the posted pad, is not the secret the statement commits to;
    /// for a sealed request, it does not open the statement's masked-secret commitment
    /// (`account::request::MASKED_COMMIT`).
    pub const SATS: u32 = 9;
    /// `Open` past the conclusion, or over records `Commit` would not have taken (unreachable for a
    /// committed buffer: see `open::OpenState::open`).
    pub const OPEN: u32 = 11;
    pub const QUERY: u32 = 12;
    /// An act whose time has not come (a `Settle`, `Reopen` or stranger's `CloseRequest` before
    /// its slot, `ExpireSeat` at slot 0), `CloseAttestation` of a record whose seat is still live
    /// (a seat account of the program's, its expiry not passed) among them.
    pub const TOO_EARLY: u32 = 13;
    pub const STALE: u32 = 14;
    // 15 retired (slashing). 16 retired (a withdrawal above a seat's earned fees).
    // 17 retired (a configuration).
    // 18 retired (a commitment after its claim window: there is no claim).
    /// A seat whose key has expired (`account::seat::EXPIRY` before the slot): at `CreateRequest`
    /// a listed seat; at `Commit` the serving seat, or one whose key expires before the release
    /// end; at `Release` and `RotateSeatRoot` the seat.
    pub const SEAT_EXPIRED: u32 = 19;
    // 20 retired (the statement's slot, design D7).
    /// The pad and salt posted at `Commit` do not open the statement's pad commitment.
    pub const PAD: u32 = 21;
    /// The account to close is still referred to (a request whose buffer is open).
    pub const IN_USE: u32 = 22;
    /// The template buffer's bytes do not hash to the template digest the request names, or they
    /// are a `HEAD` request, which no query can be answered from.
    pub const TEMPLATE: u32 = 23;
    /// The request's terms do not fit its mode (a self-proving request with a prover fee, a listed
    /// prover or a prover paid only on a match; a pool request with a shape other than joint,
    /// allowing the asymmetric engine, or sealed).
    pub const MODE: u32 = 24;
    /// A buffer: not one derived for its maker and the request (the response buffer, or for
    /// `Write` and `CreateRequest` the template buffer), not the program's, a write past its end or
    /// into a buffer whose head is set (a `Commit` or `CreateRequest` took it); at `Commit` a
    /// length outside a response's, a head already set, or records that are not whole records with
    /// application-data headers; at `CreateRequest` a template of no length or longer than
    /// `account::request::MAX_TEMPLATE`, or a head already set.
    pub const BUFFER: u32 = 25;
    /// The request's policy (`account::request::REQUEST_SHAPE`, `CHECK`, `PROVER_PAY`): one this
    /// program does not know at creation, or at `Commit` a statement whose split, engine, or check
    /// the policy does not allow (`pqtlsn_sol_wire::policy::serve`).
    pub const POLICY: u32 = 26;
    /// A `Commit` by a key the request does not allow at its slot (`account::request::may_commit`):
    /// in a self-proving request any key but the requester; in a pool request that lists provers
    /// (`account::request::PROVERS`) a key it does not list, or one of its later provers before
    /// `account::request::OPENED_SLOT` + `account::request::PROVER_WINDOW_SLOTS`. At
    /// `CreateRequest`, a pool request listing more than `account::request::MAX_PROVERS`, a zero
    /// key, or one twice.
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
    // 31 retired (a buffer whose records do not hash to the `R` in `Commit`'s data: `R` is the
    // hash of the buffer's records now, and a write missing shows as the endorsement's
    // `SIGNATURE`).
    /// `RotateSeatRoot` of an attested seat (`account::seat::ATTESTED_UNTIL` not zero): its key is
    /// the one its attestation names, for good.
    pub const SEAT_ATTESTED: u32 = 32;
    /// A `Commit` with an endorsement of an attested seat whose last registration no longer counts
    /// (`account::seat::ATTESTED_UNTIL` before the clock): it registers a fresh quote first. At
    /// `CreateRequest`, a listed seat in that state.
    pub const ATTESTATION_LAPSED: u32 = 33;
    /// A release token that does not open the release lock the serving seat's endorsement signed
    /// (`account::request::RELEASE_LOCK`).
    pub const LOCK: u32 = 34;
    /// A seat the request does not list (`account::request::SEATS`): at `CreateRequest`, none,
    /// more than `account::request::MAX_SEATS` or one twice; at `Commit`, a seat account not among
    /// them.
    pub const SEATS: u32 = 35;
    /// A `Commit` at or after the commit-by slot the seat's endorsement signed
    /// (`account::request::COMMIT_BY`), or an endorsement whose commit-by slot is past the
    /// request's deadline: the seat no longer waits for it.
    pub const LATE: u32 = 36;
    /// A `Commit` of a statement whose engine the request refuses (`account::request::ENGINES`:
    /// an asymmetric session of an authenticated-only request).
    pub const ENGINE: u32 = 37;
    /// A `Commit` with a seat struck from the request (`account::request::STRUCK`): its silence
    /// ended an earlier attempt.
    pub const STRUCK: u32 = 38;
}

fn e(code: u32) -> ProgramError {
    ProgramError::Custom(code)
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

/// A seat account of this program (`st::height_of`: its magic, and the length its key height
/// gives); its height.
fn check_seat(a: &AccountView, id: &Address) -> Result<usize, ProgramError> {
    if !a.owned_by(id) {
        return Err(STATE);
    }
    st::height_of(&a.try_borrow()?).ok_or(STATE)
}

fn signer(a: &AccountView) -> ProgramResult {
    if a.is_signer() {
        Ok(())
    } else {
        Err(SIGNER)
    }
}

/// Create the PDA `target` of `seeds || [bump]`, `bump` as the client derived it (one
/// `create_program_address`, no search), owned by `owner`, with `len` bytes. For an account whose
/// address need not be the only one its seeds give: every later instruction and reader derives it
/// with the bump the program stores.
fn create_pda(id: &Address, payer: &AccountView, target: &AccountView, seeds: &[&[u8]], bump: u8, len: usize, owner: &Address) -> ProgramResult {
    let b = [bump];
    let mut with: [&[u8]; 5] = [&b; 5];
    let n = seeds.len();
    if n > 4 {
        return Err(BAD);
    }
    with[..n].copy_from_slice(seeds);
    let addr = Address::create_program_address(&with[..=n], id).map_err(|_| ProgramError::InvalidSeeds)?;
    if target.address() != &addr {
        return Err(ProgramError::InvalidSeeds);
    }
    create_at(payer, target, seeds, bump, len, owner)
}

/// Create the PDA `target` of `seeds` at its canonical bump, searched for here (for an account
/// whose seeds must give one address only: a record readers find by deriving it), owned by
/// `owner`, with `len` bytes; returns the bump.
fn create_canonical(
    id: &Address,
    payer: &AccountView,
    target: &AccountView,
    seeds: &[&[u8]],
    len: usize,
    owner: &Address,
) -> Result<u8, ProgramError> {
    let (addr, bump) = Address::find_program_address(seeds, id);
    if target.address() != &addr {
        return Err(ProgramError::InvalidSeeds);
    }
    create_at(payer, target, seeds, bump, len, owner)?;
    Ok(bump)
}

/// Create `target`, the PDA of `seeds || [bump]` (checked by the caller), owned by `owner`, with
/// `len` bytes, `payer` paying its rent.
fn create_at(payer: &AccountView, target: &AccountView, seeds: &[&[u8]], bump: u8, len: usize, owner: &Address) -> ProgramResult {
    signer(payer)?;
    if !target.owned_by(&pinocchio_system::ID) || target.data_len() != 0 {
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
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Dispatch.

pub fn process(id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (&op, d) = data.split_first().ok_or(BAD)?;
    match op {
        ix::CREATE_SEAT => create_seat(id, accounts, d),
        ix::ROTATE_SEAT_ROOT => rotate_seat_root(id, accounts, d),
        ix::CREATE_REQUEST => create_request(id, accounts, d),
        ix::COMMIT => commit(id, accounts, d),
        ix::RELEASE => release(id, accounts, d),
        ix::WRITE => write(id, accounts, d),
        ix::OPEN => open(id, accounts, d),
        ix::CLOSE_BUFFER => close_buffer(id, accounts, d),
        ix::SETTLE => settle(id, accounts, d),
        ix::CLOSE_REQUEST => close_request(id, accounts, d),
        ix::REOPEN => reopen(id, accounts, d),
        ix::EXPIRE_SEAT => expire_seat(id, accounts, d),
        ix::CLOSE_SEAT => close_seat(id, accounts, d),
        pqtlsn_sol_wire::attest::POST_TDX_CA => attest::post_ca(id, accounts, d),
        pqtlsn_sol_wire::attest::POST_TDX_CRL => attest::post_crl(id, accounts, d),
        pqtlsn_sol_wire::attest::POST_TDX_TCB_INFO => attest::post_tcb_info(id, accounts, d),
        pqtlsn_sol_wire::attest::POST_TDX_QE_IDENTITY => attest::post_qe_identity(id, accounts, d),
        pqtlsn_sol_wire::attest::REGISTER_ATTESTED_SEAT => attest::register(id, accounts, d),
        pqtlsn_sol_wire::attest::TDX_BUFFER_WRITE => attest::buffer_write(id, accounts, d),
        pqtlsn_sol_wire::attest::TDX_BUFFER_POST => attest::buffer_post(id, accounts, d),
        pqtlsn_sol_wire::attest::TDX_BUFFER_CLOSE => attest::buffer_close(id, accounts, d),
        pqtlsn_sol_wire::attest::CLOSE_ATTESTATION => attest::close_attestation(id, accounts, d),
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
/// created with: a seat closed and made again with another key lands elsewhere, and the same
/// contents again carry the same first key, whose record ([`register_key`]) refuses them. The
/// owner's signature is also what names the seat's link key ([`st::LINK_KEY`]): nothing changes
/// it afterwards.
fn create_seat(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [owner, seat, key_record, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(owner)?;
    let (&bump, d) = d.split_last().ok_or(BAD)?;
    let digest = st::digest(&SolKeccak, owner.address().as_array(), d).ok_or(BAD)?;
    let expiry = u64::from_le_bytes(ix_arr(d, st::CREATE_EXPIRY)?);
    let height = d[st::CREATE_HEIGHT];
    if !jorts::valid_height(usize::from(height)) {
        return Err(BAD);
    }
    let (slot, _) = chain::clock()?;
    if expiry <= slot {
        return Err(BAD);
    }
    // The key's record refuses a key any seat was created with or rotated to: so another seat with
    // this key, and this seat made again after its close, which only its own contents address.
    // The leaf bitmap is the account's tail, sized by the height (`st::len`): the owner pays its
    // rent with the rest and has it back at `CloseSeat`.
    create_pda(id, owner, seat, &[SEAT_SEED, &digest], bump, st::len(usize::from(height)), id)?;
    register_key(id, owner, key_record, &ix_arr(d, st::CREATE_PK)?)?;
    let seat_addr = Address::new_from_array(*seat.address().as_array());
    let mut s = seat.try_borrow_mut()?;
    s[..8].copy_from_slice(&st::MAGIC);
    s[st::OWNER..st::OWNER + 32].copy_from_slice(owner.address().as_ref());
    s[st::DIGEST..st::DIGEST + 32].copy_from_slice(&digest);
    s[st::GENESIS..st::GENESIS + 32].copy_from_slice(&d[..st::CREATE_PK]);
    s[st::PK_SEED..st::PK_SEED + 40].copy_from_slice(&d[st::CREATE_PK..st::CREATE_EXPIRY]);
    s[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&d[st::CREATE_EXPIRY..st::CREATE_LINK_KEY]);
    s[st::LINK_KEY..st::LINK_KEY + 32].copy_from_slice(&d[st::CREATE_LINK_KEY..st::CREATE_HEIGHT]);
    s[st::HEIGHT] = height;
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

/// An attested seat ([`st::ATTESTED_UNTIL`] not zero) is committed with and releases only while a
/// registration of it counts: until that time, its last second included. With
/// `RegisterAttestedSeat` taking only a seat no `Commit` took an endorsement of and
/// `RotateSeatRoot` refusing an attested one, every endorsement a `Commit` takes of such a seat,
/// and so every answer it releases, is its attested key's, at most
/// `pqtlsn_attest::ATTESTATION_PERIOD_S` after a fresh quote of it was checked
/// (`pqtlsn_sol_wire::attest::attested_answer`). A seat that was never attested is held to no
/// time.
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
    check_seat(seat, id)?;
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

/// Verify `sig` by the seat's current key, at the seat's height, over `msg`, with a leaf no `Commit`
/// took before, and mark the leaf used (an endorsement at `Commit`; `mark` false for a rotation,
/// which clears the bitmap anyway).
fn sign_once(s: &mut [u8], msg: &[u8; 32], sig: &[u8], mark: bool) -> ProgramResult {
    let pk: [u8; jorts::PK_LEN] = arr(s, st::PK_SEED)?;
    let height = st::height_of(s).ok_or(STATE)?;
    let leaf = jorts::verify(&SolKeccak, &pk, height, msg, sig).ok_or(e(err::SIGNATURE))? as usize;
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
/// starts or clears for `pk` is the only one `pk` ever has (review K1). The record is at the
/// canonical bump, searched for here and nowhere else: with a bump from the client, a second
/// record of the same key could be made at another bump.
fn register_key(id: &Address, payer: &AccountView, record: &mut AccountView, pk: &[u8; 40]) -> ProgramResult {
    let (seed, root) = pk.split_at(20);
    let (addr, bump) = Address::find_program_address(&[KEY_SEED, seed, root], id);
    if record.address() != &addr {
        return Err(ProgramError::InvalidSeeds);
    }
    if record.owned_by(id) {
        return Err(e(err::KEY_USED));
    }
    create_at(payer, record, &[KEY_SEED, seed, root], bump, key::LEN, id)?;
    record.try_borrow_mut()?[..8].copy_from_slice(&key::MAGIC);
    Ok(())
}

fn rotate_seat_root(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, seat, key_record, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    check_seat(seat, id)?;
    let seed: [u8; 20] = ix_arr(d, 0)?;
    let root: [u8; 20] = ix_arr(d, 20)?;
    let new_expiry = u64::from_le_bytes(ix_arr(d, 40)?);
    let sig = d.get(48..).ok_or(BAD)?;
    let (slot, _) = chain::clock()?;
    if new_expiry <= slot {
        return Err(BAD);
    }
    // An attested seat keeps the key its attestation names, for good: every endorsement a
    // `Commit` takes of it is then that key's.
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
    // A leaf whose endorsement a `Commit` took cannot sign the rotation too (sol-review F8c).
    sign_once(&mut s, &rotation.digest(&SolKeccak), sig, false)?;
    wr(&mut s, st::PK_SEED, &seed)?;
    wr(&mut s, st::PK_ROOT, &root)?;
    wr(&mut s, st::EPOCH, &epoch.wrapping_add(1).to_le_bytes())?;
    wr(&mut s, st::EXPIRY, &new_expiry.to_le_bytes())?;
    s[st::LEAVES..].fill(0);
    seat_event(event::ROTATE, &Address::new_from_array(seat_addr), &s)
}

// ---------------------------------------------------------------------------------------------
// Requests.

fn request_signer_parts(r: &[u8]) -> Result<([u8; 32], [u8; 8], [u8; 1]), ProgramError> {
    Ok((arr(r, rq::REQUESTER)?, arr(r, rq::NONCE)?, [r[rq::BUMP]]))
}

// The heads of the buffers a request takes, its results account's among them, are one width.
const _: () = assert!(rq::RESULTS_HEAD == rq::BUFFER_HEAD);

/// The requester creates a request listing 1 to [`rq::MAX_SEATS`] live seats (the accounts after
/// `builder_token`, after a pool request's template buffer and a batch's results account; no two
/// the same; each one's key unexpired ([`err::SEAT_EXPIRED`]) and, if attested, its registration
/// counting ([`err::ATTESTATION_LAPSED`])), open to a commitment by any key it allows ([`rq::may_commit`]) with any of them;
/// nothing is reserved until that commitment. A pool request's templates are public in its
/// template buffer, which it takes: the account the requester derives for it
/// ([`rq::template_seed`]), its head zero, its bytes a list of [`rq::N_REQUESTS`] templates
/// hashing to the request's template digest ([`rq::list_digest`]); its head is then the request,
/// so nobody writes it again, and it lives as long as the request ([`close_request`]). A request of
/// several requests takes its results account the same way ([`rq::results_seed`]).
fn create_request(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, requester, req, escrow, requester_token, mint, token, _system, builder_token, rest @ ..] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    signer(requester)?;
    // The builders' account must take the share `Settle` pays it before anything is funded.
    if !chain::is_builder_address(builder_token) || !chain::builder_account_takes(builder_token)? {
        return Err(e(err::BUILDER));
    }
    let (c, bumps) = ix::CreateRequest::parse(d).ok_or(BAD)?;
    let n_requests = usize::from(c.n_requests);
    let (template, rest) = if c.mode == rq::MODE_POOL {
        let (t, s) = rest.split_first_mut().ok_or(ProgramError::NotEnoughAccountKeys)?;
        (Some(t), s)
    } else {
        (None, rest)
    };
    let (results, seats) = if n_requests > 1 {
        let (t, s) = rest.split_first_mut().ok_or(ProgramError::NotEnoughAccountKeys)?;
        (Some(t), s)
    } else {
        (None, rest)
    };
    if !(1..=rq::MAX_SEATS).contains(&seats.len()) {
        return Err(e(err::SEATS));
    }
    let (slot, unix) = chain::clock()?;
    // Live seats only: a seat whose key has expired, or an attested one whose registration has
    // lapsed, could never be committed with, and a request listing only such seats would hold its
    // escrow to its deadline for nothing.
    for (i, seat) in seats.iter().enumerate() {
        check_seat(seat, id)?;
        if seats[..i].iter().any(|o| o.address() == seat.address()) {
            return Err(e(err::SEATS));
        }
        let s = seat.try_borrow()?;
        seat_live(&s, slot)?;
        attestation_counts(&s, unix)?;
    }
    let n_queries = c.query.len() / rq::QUERY_SIZE;
    if c.url.len() > rq::MAX_URL || c.query.len() % rq::QUERY_SIZE != 0 || !(1..=rq::MAX_QUERIES).contains(&n_queries) || c.server_name.is_empty() {
        return Err(BAD);
    }
    // The request count and the response limits (0 is the largest; above the largest, refused).
    let (max_records, max_bytes) = c.limits().ok_or(BAD)?;
    if !(1..=rq::MAX_REQUESTS).contains(&n_requests) {
        return Err(BAD);
    }
    // The policy: one the table of combinations every component shares takes
    // (`policy::request`: the seat, the prover and the pages decide by the same function, and
    // every policy it takes has a session that can be committed). An unknown mode and the rules
    // about a mode are `MODE`; every other refusal is `POLICY`.
    let Some(policy) = c.policy() else {
        return Err(e(if policy::Mode::from_byte(c.mode).is_none() { err::MODE } else { err::POLICY }));
    };
    match policy::request(&policy) {
        Ok(()) => {}
        Err(policy::Rule::SelfPaysNoProver | policy::Rule::PoolTail | policy::Rule::PoolAnyEngine | policy::Rule::PoolSealed) => {
            return Err(e(err::MODE))
        }
        Err(_) => return Err(e(err::POLICY)),
    }
    // A sealed request names the recipient its pad is sealed to; a public one names none.
    if !c.recipient_fits() {
        return Err(e(err::POLICY));
    }
    // The mode's parameters. The requester as its own prover: nobody to pay or name, nobody to
    // exclude.
    if policy.mode == policy::Mode::SelfProving && (c.prover_fee != 0 || !c.provers.is_empty()) {
        return Err(e(err::MODE));
    }
    // A pool request's provers: at most `MAX_PROVERS`, none zero, no two the same (the first of
    // them is the one with the window, `rq::may_commit`).
    if c.provers.len() > rq::MAX_PROVERS || c.provers.iter().enumerate().any(|(i, p)| *p == [0; 32] || c.provers[..i].contains(p)) {
        return Err(e(err::NOT_NAMED));
    }
    // Several requests are several joint records: a tail is the last record's alone.
    if n_requests > 1 && policy.shape != policy::Shape::Joint {
        return Err(e(err::POLICY));
    }
    // A pool prover learns the requests from the template buffer: the requester's, untaken, the
    // list of `n_requests` templates whose digest the request names.
    let template_len = match &template {
        None => 0,
        Some(t) => {
            own_template(id, req.address(), requester.address(), t)?;
            let n = t.data_len().checked_sub(rq::BUFFER_HEAD).filter(|n| (1..=rq::MAX_TEMPLATE).contains(n)).ok_or(e(err::BUFFER))?;
            let b = t.try_borrow()?;
            if b[..rq::BUFFER_HEAD].iter().any(|x| *x != 0) {
                return Err(e(err::BUFFER));
            }
            let mut list = &b[rq::BUFFER_HEAD..];
            if rq::list_digest(&SolKeccak, list) != Some((c.template, n_requests)) {
                return Err(e(err::TEMPLATE));
            }
            // No HEAD request: a HEAD response has no body, and every query reads one (a byte range
            // of at least one byte, or a JSON value). The splitter and the extractor frame a
            // response as every other method's, so they would take a HEAD response's header
            // section, whose Content-Length is its GET's, for a message still to come.
            while let Some((one, more)) = rq::split_template(list) {
                if rq::template_text(one).starts_with(b"HEAD ") {
                    return Err(e(err::TEMPLATE));
                }
                list = more;
            }
            n
        }
    };
    // Several requests: the results account the requester made for this request, untaken, of the
    // length the counts give.
    if let Some(res) = &results {
        derived(id, requester.address(), &rq::results_seed(req.address().as_array()), res)?;
        if res.data_len() != rq::results_len(n_requests, n_queries) || res.try_borrow()?[..rq::RESULTS_HEAD].iter().any(|x| *x != 0) {
            return Err(e(err::BUFFER));
        }
    }
    let server_id = digest::server_id(&SolKeccak, c.server_name, &c.spki_sha256).ok_or(BAD)?;
    // Each query is copied into an aligned buffer and checked before anything is created.
    for i in 0..n_queries {
        let mut qbuf = [0u64; rq::QUERY_SIZE.div_ceil(8)];
        if query_in(c.query, i, &mut qbuf)?.validate().is_err() {
            return Err(e(err::QUERY));
        }
    }
    // At most `MAX_DEADLINE_SLOTS` ahead: every slot the request waits for then comes (K7).
    if c.deadline_slot <= slot || c.deadline_slot - slot > rq::MAX_DEADLINE_SLOTS {
        return Err(e(err::DEADLINE));
    }
    // Both fees and the builders' share of each, as this program computes them now; the shares are
    // stored, and `Settle` pays what is stored.
    let escrowed = rq::escrow_total(c.prover_fee, c.seat_fee).ok_or(ProgramError::ArithmeticOverflow)?;
    let dec = dregg::dregg_decimals(mint)?;
    let nonce = c.nonce.to_le_bytes();
    let len = tail::len(n_queries, n_requests);
    create_pda(id, payer, req, &[REQUEST_SEED, requester.address().as_ref(), &nonce], bumps.request, len, id)?;
    create_pda(id, payer, escrow, &[ESCROW_SEED, req.address().as_ref()], bumps.escrow, dregg::TOKEN_ACCOUNT_LEN, &dregg::TOKEN_2022)?;
    dregg::init_token_account(token, escrow, mint, req.address())?;
    dregg::transfer(token, requester_token, mint, escrow, requester, escrowed, dec, &[])?;
    let mut r = req.try_borrow_mut()?;
    r[..8].copy_from_slice(&rq::MAGIC);
    r[rq::BUMP] = bumps.request;
    r[rq::ESCROW_BUMP] = bumps.escrow;
    r[rq::MODE] = c.mode;
    r[rq::REQUEST_SHAPE] = c.shape;
    wr(&mut r, rq::NONCE, &nonce)?;
    wr(&mut r, rq::REQUESTER, requester.address().as_ref())?;
    // The serving seat ([`rq::SEAT`]) stays zero until `Commit` records one of these.
    r[rq::N_SEATS] = seats.len() as u8;
    for (i, seat) in seats.iter().enumerate() {
        wr(&mut r, rq::SEATS + 32 * i, seat.address().as_ref())?;
    }
    wr(&mut r, rq::SPKI_SHA256, &c.spki_sha256)?;
    wr(&mut r, rq::SERVER_ID, &server_id)?;
    wr(&mut r, rq::TEMPLATE, &c.template)?;
    wr(&mut r, rq::CREATED_SLOT, &slot.to_le_bytes())?;
    wr(&mut r, rq::OPENED_SLOT, &slot.to_le_bytes())?;
    wr(&mut r, rq::DEADLINE_SLOT, &c.deadline_slot.to_le_bytes())?;
    wr(&mut r, rq::PROVER_FEE, &c.prover_fee.to_le_bytes())?;
    wr(&mut r, rq::SEAT_FEE, &c.seat_fee.to_le_bytes())?;
    wr(&mut r, rq::BUILDER_ON_PROVER, &rq::builder_share(c.prover_fee).to_le_bytes())?;
    wr(&mut r, rq::BUILDER_ON_SEAT, &rq::builder_share(c.seat_fee).to_le_bytes())?;
    // Whose those shares are, fixed now: a later build's wallet does not redirect them (F3).
    wr(&mut r, rq::BUILDER_WALLET, chain::BUILDER_OWNER.as_ref())?;
    r[rq::N_PROVERS] = c.provers.len() as u8;
    for (i, p) in c.provers.iter().enumerate() {
        wr(&mut r, rq::PROVERS + 32 * i, p)?;
    }
    r[rq::PROVER_PAY] = c.prover_pay;
    r[rq::CHECK] = c.check;
    r[rq::ENGINES] = c.engines;
    r[rq::ANSWER] = c.answer;
    wr(&mut r, rq::RECIPIENT, &c.recipient)?;
    r[rq::STATE] = rq::OPEN;
    wr(&mut r, rq::PAYER, payer.address().as_ref())?;
    wr(&mut r, rq::URL_LEN, &(c.url.len() as u16).to_le_bytes())?;
    wr(&mut r, rq::URL, c.url)?;
    wr(&mut r, rq::TEMPLATE_LEN, &(template_len as u16).to_le_bytes())?;
    r[rq::N_QUERIES] = n_queries as u8;
    r[rq::N_REQUESTS] = n_requests as u8;
    wr(&mut r, rq::MAX_RESPONSE_RECORDS, &max_records.to_le_bytes())?;
    wr(&mut r, rq::MAX_RESPONSE_BYTES, &max_bytes.to_le_bytes())?;
    wr(&mut r, rq::RESULTS, &(tail::results(n_queries) as u32).to_le_bytes())?;
    wr(&mut r, tail::QUERY, c.query)?;
    drop(r);
    for taken in [template, results].into_iter().flatten() {
        taken.try_borrow_mut()?[..rq::BUFFER_HEAD].copy_from_slice(req.address().as_ref());
    }
    Ok(())
}

/// A request account of this program: its magic, and its length the tail its queries make.
fn load_request(id: &Address, req: &AccountView) -> ProgramResult {
    if !req.owned_by(id) {
        return Err(STATE);
    }
    let r = req.try_borrow()?;
    if !rq::is_request(&r) {
        return Err(STATE);
    }
    let (q, n) = (tail::n_queries(&r).ok_or(STATE)?, tail::n_requests(&r).ok_or(STATE)?);
    if r.len() != tail::len(q, n) {
        return Err(STATE);
    }
    Ok(())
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

/// The statement as the request demands it: a shared handshake with deferred release (kind 2;
/// a relayed or a resumed statement is never this program's), for this request, its submitter
/// `submitter` and the serving seat `seat` (its account's data `seat_data`).
fn check_statement<'s>(
    id: &Address,
    req: &Address,
    r: &[u8],
    submitter: &Address,
    seat: &Address,
    seat_data: &[u8],
    s: &'s Statement,
    unix: i64,
) -> Result<(&'s Shared, [u8; 32]), ProgramError> {
    let bad = || e(err::STATEMENT);
    // Deferred (the pad posted) or sealed (the masked secret committed): which one the request's
    // answer takes is the policy's (`policy::Rule::AnswerRelease`, below).
    let Statement::Shared(
        sh @ Shared { release: Release::Deferred { pad_commit: release_commit } | Release::Sealed { masked_commit: release_commit }, .. },
    ) = s
    else {
        return Err(bad());
    };
    // The session signed this request's context: this program, the cluster the seat's owner
    // declared at `CreateSeat` (the program has no other), the request's address, the key that
    // alone may commit it (the signer here) and the seat that served it. So another prover cannot
    // commit the statement, and no other listed seat's endorsement fits it.
    let want = context::context(&SolKeccak, id.as_array(), &arr(seat_data, st::GENESIS)?, req.as_array(), submitter.as_array(), seat.as_array());
    if sh.core.context != want || sh.core.server_id != arr::<32>(r, rq::SERVER_ID)? || sh.core.template != arr::<32>(r, rq::TEMPLATE)? {
        return Err(bad());
    }
    // The session the statement describes is one the two tables have for this request's policy
    // (`policy::serve` over `table::Session::of_statement`): the function the seat admitted the
    // session by at its hello, so nothing is first refused here. One seat: a deferred statement
    // names no other (`Statement::from_bytes`), and the notary's `DeferredOneSeat` agrees. A rule
    // about the request's policy is `POLICY`; a rule about the session by itself (the engines,
    // the suite the program opens, the prover holding the connection) is `STATEMENT`.
    let policy = policy::Request::read(r).ok_or(e(err::POLICY))?;
    let session = Session::of_statement(s, policy.check).ok_or_else(bad)?;
    if let Err(refusal) = policy::serve(&policy, &session) {
        if refusal == Refusal::Sol(policy::Rule::EngineNotAllowed) {
            return Err(e(err::ENGINE));
        }
        let about_the_policy = match refusal {
            Refusal::Sol(rule) => {
                matches!(rule, policy::Rule::ShapeMismatch | policy::Rule::CheckNotRun | policy::Rule::AnswerRelease)
                    || matches!(rule.at(), policy::At::Create)
            }
            Refusal::Notary(rule) => matches!(rule, table::Rule::CheckAsksServer),
        };
        return Err(if about_the_policy { e(err::POLICY) } else { bad() });
    }
    let t = i64::try_from(sh.core.time_unix).map_err(|_| bad())?;
    // The session ran recently: within the seat's skew of its endorsement, which the commitment
    // follows inside the longest commit window ([`rq::STATEMENT_SKEW`]). So the answer's time is
    // the cluster's within that bound whatever the seat's clock said. When it ran relative to the
    // commitment is not bound otherwise (design D7): a prover choosing its moment, or running
    // again, forges nothing.
    if unix.abs_diff(t) > rq::STATEMENT_SKEW {
        return Err(e(err::STALE));
    }
    Ok((sh, *release_commit))
}

/// The buffer `submitter` uploads for request `req` into: the account at
/// `create_with_seed(submitter, buffer_seed(request), program)`, the program's. A buffer made for
/// another request, or by another key, is not this request's (its rent goes to the key it derives
/// from).
fn own_buffer(id: &Address, req: &Address, submitter: &Address, buffer: &AccountView) -> ProgramResult {
    derived(id, submitter, &rq::buffer_seed(req.as_array()), buffer)
}

/// The template buffer `requester` uploads a pool request's template into: the account at
/// `create_with_seed(requester, template_seed(request), program)`, the program's. Its seed is
/// never a response buffer's, so `Commit` never takes it.
fn own_template(id: &Address, req: &Address, requester: &Address, buffer: &AccountView) -> ProgramResult {
    derived(id, requester, &rq::template_seed(req.as_array()), buffer)
}

/// The framed length (`5 +` its header's length) of each record of `records`, a buffer
/// `pqtlsn_wire::records::tile` took.
fn framed_lens(records: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let mut at = 0usize;
    core::iter::from_fn(move || {
        let h = records.get(at + 3..at + 5)?;
        let n = 5 + usize::from(u16::from_be_bytes([h[0], h[1]]));
        at += n;
        Some(n)
    })
}

/// Whether `a` is the program's account at `create_with_seed(maker, seed, program)`.
fn derived(id: &Address, maker: &Address, seed: &[u8; 32], a: &AccountView) -> ProgramResult {
    if *a.address().as_array() != SolSha.hashv(&[maker.as_ref(), seed, id.as_ref()]) || !a.owned_by(id) {
        return Err(e(err::BUFFER));
    }
    Ok(())
}

/// The whole commitment of an open request, in one instruction (`ix::COMMIT`): the first one the
/// program takes is the request's only one, and nothing reserves the request before it. Checked
/// in this order, each refusal moving nothing:
///
/// 1. the request is [`rq::OPEN`] ([`err::WRONG_STATE`]: a second prover's `Commit` stops here)
///    and the slot strictly before its deadline ([`err::DEADLINE`]);
/// 2. the signer may commit it at this slot ([`rq::may_commit`], [`err::NOT_NAMED`]): in a pool
///    request listing provers, its first at any slot, the others once
///    [`rq::PROVER_WINDOW_SLOTS`] have passed since [`rq::OPENED_SLOT`];
/// 3. `seat` is a live seat ([`STATE`]) the request lists ([`err::SEATS`]) and has not struck
///    ([`err::STRUCK`]), its key unexpired ([`err::SEAT_EXPIRED`]) and, if attested, its
///    registration counting
///    ([`err::ATTESTATION_LAPSED`]) and `record` its attestation record ([`STATE`]): the
///    registration is read here and not at `Release`, which signs nothing
///    (`pqtlsn_sol_wire::attest::attested_answer`);
/// 4. the statement is this request's, for this submitter and seat, of an engine the request
///    allows ([`check_statement`]: [`err::STATEMENT`], [`err::POLICY`], [`err::ENGINE`],
///    [`err::STALE`]), and `pad`, `salt` open its pad commitment ([`err::PAD`]); a sealed request
///    ([`rq::ANSWER_SEALED`]) takes a sealed statement instead, and its data carries the pad sealed
///    to the recipient ([`rq::SEALED_PAD`], not read) in the pad and salt's place;
/// 5. the buffer is the submitter's for this request ([`own_buffer`]), its head zero, its length
///    an endorsement and at most the request's byte limit ([`rq::MAX_RESPONSE_BYTES`]) and one
///    record ([`rq::MAX_RECORD`]) of records that tile, within the request's limits or crossing one
///    at the last record (`pqtlsn_wire::records::over_limit`, recorded in [`rq::OVER`]: the server
///    sent more and the prover stopped at the record that crossed) ([`err::BUFFER`]); `R` is
///    `Keccak-256` of the records;
/// 6. the slot is strictly before the commit-by slot beside the endorsement, which is at most the
///    deadline ([`err::LATE`]), and the seat's key does not expire before the release end that
///    slot sets ([`rq::release_end`], [`err::SEAT_EXPIRED`]): the seat is still waiting for this
///    commitment, and can still release it;
/// 7. the endorsement in the buffer verifies under the seat's current key over
///    [`Endorsement::digest`] of this program, the request, its instance
///    ([`rq::CREATED_SLOT`]) and attempt ([`rq::ATTEMPT`]), the seat, the statement digest, `R`, and the lock and commit-by slot
///    beside it ([`err::SIGNATURE`]), on a leaf no `Commit` took ([`err::LEAF_USED`]), which is
///    marked.
///
/// Then the commitment is recorded for good (submitter, serving seat, its owner, link key and,
/// if attested, its record's appraisal ([`rq::APPRAISAL`]: the one this endorsement was taken
/// under), engine, statement digest, SATS commitment, `R`, record count, pad, release lock,
/// commit-by slot, buffer, slot), the buffer's
/// head names the request, and a request that takes a bond ([`rq::bond`] not zero) takes it from
/// `prover_token`, a DREGG account the submitter signs for.
///
/// A sealed request's pad is never public: the program keeps the statement's masked-secret
/// commitment ([`rq::MASKED_COMMIT`]) for `Release`, and the box the recipient alone opens.
///
/// The pad is public only here, with `R` in the same instruction: the seat holds `SATS_0 xor pad`,
/// so with the pad public before `R` is fixed the seat would hold the secret and could seal records
/// of its own for a party on the prover's path. A `Commit` that is included but fails publishes
/// its pad all the same (review K4): only the submitter writes its buffer, with the records it
/// received before its pad left it, so a later `Commit` of the same session commits the same
/// records; a submitter that commits records the seat made is a prover colluding with the seat,
/// against which nothing here stands.
fn commit(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let (submitter, req, seat, record, buffer, bonding) = match a {
        [submitter, req, seat, record, buffer] => (submitter, req, seat, record, buffer, None),
        [submitter, req, seat, record, buffer, prover_token, escrow, mint, token] => {
            (submitter, req, seat, record, buffer, Some((prover_token, escrow, mint, token)))
        }
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    signer(submitter)?;
    load_request(id, req)?;
    // A public request's prover posts its pad and salt; a sealed one's posts its pad sealed to the
    // recipient, which the program stores and never reads.
    let sealed = req.try_borrow()?[rq::ANSWER] == rq::ANSWER_SEALED;
    if d.len() != if sealed { ix::COMMIT_SEALED_LEN - 1 } else { ix::COMMIT_LEN - 1 } {
        return Err(BAD);
    }
    let (bytes, opening) = d.split_at(SHARED_LEN);
    let s = Statement::from_bytes(bytes).map_err(|_| e(err::STATEMENT))?;
    let (slot, unix) = chain::clock()?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    let seat_addr = Address::new_from_array(*seat.address().as_array());
    // What the seat's endorsement names and the request records: Keccak-256 of the statement.
    let statement_digest = SolKeccak.hash(bytes);
    let (sh, release_commit, bond, instance, attempt, deadline, max_records, max_bytes) = {
        let r = req.try_borrow()?;
        if r[rq::STATE] != rq::OPEN {
            return Err(e(err::WRONG_STATE));
        }
        if slot >= rd_u64(&r, rq::DEADLINE_SLOT)? {
            return Err(e(err::DEADLINE));
        }
        if !rq::may_commit(&r, submitter.address().as_array(), slot) {
            return Err(e(err::NOT_NAMED));
        }
        check_seat(seat, id)?;
        if !rq::lists(&r, seat_addr.as_array()) {
            return Err(e(err::SEATS));
        }
        if rq::struck(&r, seat_addr.as_array()) {
            return Err(e(err::STRUCK));
        }
        let s_data = seat.try_borrow()?;
        seat_live(&s_data, slot)?;
        attestation_counts(&s_data, unix)?;
        if rd_u32(&s_data, st::ATTESTED_UNTIL)? != 0 {
            attest::check_record(id, record, &seat_addr)?;
        }
        // The statement's release commitment: the pad commitment, which the posted pad and salt
        // open, or (sealed) the masked-secret commitment, which `Release` checks.
        let (sh, release_commit) = check_statement(id, &req_addr, &r, submitter.address(), &seat_addr, &s_data, &s, unix)?;
        if !sealed {
            let (pad, salt): ([u8; 32], [u8; 32]) = (ix_arr(opening, 0)?, ix_arr(opening, 32)?);
            if digest::pad_commitment(&SolKeccak, &pad, &salt) != release_commit {
                return Err(e(err::PAD));
            }
        }
        let bond = rq::bond(&r).ok_or(STATE)?;
        if let (true, Some((_, escrow, ..))) = (bond != 0, &bonding) {
            check_escrow_at(id, &req_addr, &r, escrow)?;
        }
        let max_records = u32::from(u16::from_le_bytes(arr(&r, rq::MAX_RESPONSE_RECORDS)?));
        (
            sh,
            release_commit,
            bond,
            rd_u64(&r, rq::CREATED_SLOT)?,
            rd_u32(&r, rq::ATTEMPT)?,
            rd_u64(&r, rq::DEADLINE_SLOT)?,
            max_records,
            rd_u32(&r, rq::MAX_RESPONSE_BYTES)?,
        )
    };
    // The buffer: the submitter's, untaken, an endorsement then whole records hashing to `R`, at
    // most the request's byte limit and the one record that may cross it.
    own_buffer(id, &req_addr, submitter.address(), buffer)?;
    let most = max_bytes as usize + rq::MAX_RECORD as usize;
    let records_len = buffer.data_len().checked_sub(rq::BUFFER_RECORDS).filter(|n| (1..=most).contains(n)).ok_or(e(err::BUFFER))?;
    let (lock, commit_by, n_records, over, want) = {
        let b = buffer.try_borrow()?;
        if b[..rq::BUFFER_HEAD].iter().any(|x| *x != 0) {
            return Err(e(err::BUFFER));
        }
        let records = &b[rq::BUFFER_RECORDS..];
        let n_records = pqtlsn_wire::records::tile(records).ok_or(e(err::BUFFER))?;
        // Within the request's limits, or crossing one at the last record (the server sent more,
        // and the prover stopped at the record that crossed); records past it are refused.
        let over = match pqtlsn_wire::records::over_limit(framed_lens(records), max_records, max_bytes) {
            pqtlsn_wire::records::Over::Within => 0,
            pqtlsn_wire::records::Over::Crossed { .. } => 1,
            pqtlsn_wire::records::Over::Past => return Err(e(err::BUFFER)),
        };
        let want = SolKeccak.hashv(&[records]);
        let en = release::endorsement_parts(&b[rq::BUFFER_HEAD..rq::BUFFER_RECORDS]).ok_or(e(err::BUFFER))?;
        // The seat's bound, in slots: it waits for this commitment, token kept, until its
        // finalized view passes `commit_by`, and can release it until `release_end(commit_by)`.
        if slot >= en.commit_by || en.commit_by > deadline {
            return Err(e(err::LATE));
        }
        if rd_u64(&seat.try_borrow()?, st::EXPIRY)? < rq::release_end(en.commit_by) {
            return Err(e(err::SEAT_EXPIRED));
        }
        // What the seat signed: this instance and attempt of the request, itself, the statement,
        // the records it saw, the lock it drew and its bound.
        let endorsement = Endorsement {
            program_id: *id.as_array(),
            request: *req_addr.as_array(),
            instance,
            attempt,
            seat: *seat_addr.as_array(),
            statement_digest,
            resp_commit: want,
            lock: *en.lock,
            commit_by: en.commit_by,
        };
        let height = st::height_of(&seat.try_borrow()?).ok_or(STATE)?;
        let sig = en.signature(height).ok_or(e(err::SIGNATURE))?;
        sign_once(&mut seat.try_borrow_mut()?, &endorsement.digest(&SolKeccak), sig, true)?;
        (*en.lock, en.commit_by, n_records, over, want)
    };
    buffer.try_borrow_mut()?[..rq::BUFFER_HEAD].copy_from_slice(req_addr.as_ref());
    {
        let mut r = req.try_borrow_mut()?;
        r[rq::STATE] = rq::COMMITTED;
        r[rq::ENGINE] = sh.engine;
        // The suite `check_statement` admitted (`policy::Rule::ChainSuite`): the opener `Open` runs.
        r[rq::SUITE] = sh.core.suite as u8;
        wr(&mut r, rq::SUBMITTER, submitter.address().as_ref())?;
        wr(&mut r, rq::SEAT, seat_addr.as_ref())?;
        wr(&mut r, rq::STATEMENT_DIGEST, &statement_digest)?;
        wr(&mut r, rq::SATS_COMMIT, &sh.core.sats_commit)?;
        wr(&mut r, rq::SEAT_OWNER, &arr::<32>(&seat.try_borrow()?, st::OWNER)?)?;
        wr(&mut r, rq::SEAT_LINK_KEY, &arr::<32>(&seat.try_borrow()?, st::LINK_KEY)?)?;
        // The appraisal the endorsement was taken under, for the answer's consumers; zero (as
        // created, or as `Reopen` left it) for a seat that is not attested.
        if rd_u32(&seat.try_borrow()?, st::ATTESTED_UNTIL)? != 0 {
            let a = record.try_borrow()?;
            wr(&mut r, rq::APPRAISAL, &a[wa::attestation::APPRAISAL..])?;
        }
        wr(&mut r, rq::RESP_COMMIT, &want)?;
        wr(&mut r, rq::N_RECORDS, &n_records.to_le_bytes())?;
        if sealed {
            wr(&mut r, rq::MASKED_COMMIT, &release_commit)?;
            wr(&mut r, rq::SEALED_PAD, opening)?;
        } else {
            wr(&mut r, rq::PAD, &opening[..32])?;
        }
        wr(&mut r, rq::RELEASE_LOCK, &lock)?;
        wr(&mut r, rq::COMMIT_BY, &commit_by.to_le_bytes())?;
        wr(&mut r, rq::BUFFER, buffer.address().as_ref())?;
        wr(&mut r, rq::BUFFER_LEN, &(records_len as u32).to_le_bytes())?;
        wr(&mut r, rq::COMMIT_SLOT, &slot.to_le_bytes())?;
        r[rq::OVER] = over;
    }
    if bond == 0 {
        return Ok(());
    }
    let Some((prover_token, escrow, mint, token)) = bonding else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let dec = dregg::dregg_decimals(mint)?;
    dregg::transfer(token, prover_token, mint, escrow, submitter, bond, dec, &[])
}

/// The request's buffer account: the one `Commit` recorded, still the program's, its head this
/// request.
fn check_buffer(id: &Address, req: &Address, r: &[u8], buffer: &AccountView) -> ProgramResult {
    if r[rq::BUFFER..rq::BUFFER + 32] != *buffer.address().as_array()
        || !buffer.owned_by(id)
        || buffer.data_len() != rq::BUFFER_RECORDS + rd_u32(r, rq::BUFFER_LEN)? as usize
        || buffer.try_borrow()?[..32] != *req.as_array()
    {
        return Err(STATE);
    }
    Ok(())
}

/// The submitter writes `bytes` at `offset` past the head of one of its buffers for `request`: its
/// response buffer before a `Commit` takes it, or (a requester) its template buffer before
/// `CreateRequest` takes it. Either take sets the head, and one rule refuses a set head. Nothing
/// of the request is read: any number of provers upload for one request at once, each into its own
/// buffer.
fn write(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [submitter, req, buffer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(submitter)?;
    own_buffer(id, req.address(), submitter.address(), buffer).or_else(|_| own_template(id, req.address(), submitter.address(), buffer))?;
    let offset = u32::from_le_bytes(ix_arr(d, 0)?) as usize;
    let bytes = &d[4..];
    let mut b = buffer.try_borrow_mut()?;
    let (head, body) = b.split_at_mut_checked(rq::BUFFER_HEAD).ok_or(e(err::BUFFER))?;
    if head.iter().any(|x| *x != 0) {
        return Err(e(err::BUFFER));
    }
    let end = offset.checked_add(bytes.len()).filter(|e| *e <= body.len()).ok_or(e(err::BUFFER))?;
    body[offset..end].copy_from_slice(bytes);
    Ok(())
}

/// The last slot the seat's release can land: the release window after the commit-by slot its
/// endorsement signed ([`rq::release_end`]), whenever in that bound the prover committed.
fn before_release_end(r: &[u8], slot: u64) -> ProgramResult {
    if slot > rq::release_end(rd_u64(r, rq::COMMIT_BY)?) {
        return Err(e(err::DEADLINE));
    }
    Ok(())
}

/// The serving seat releases its masked secret, `SATS_0 xor pad`, with the token that opens the
/// release lock its endorsement signed ([`rq::RELEASE_LOCK`]): the token is the seat's consent, and
/// no other is needed, since the commitment its endorsement named cannot change. Taken once,
/// before the release window ends, only from the serving seat while its key is unexpired (`Commit`
/// took the endorsement only if the key outlives the window; an owner that ends it early silences
/// its own seat), and only if the token opens the lock ([`err::LOCK`]) and the
/// masked secret xor the pad the prover posted is the secret the statement commits to
/// ([`err::SATS`]): the request is then released, and its open state keyed. A sealed request
/// ([`rq::ANSWER_SEALED`]) has no pad on-chain: its release is taken only if the masked secret
/// opens the statement's masked-secret commitment ([`rq::MASKED_COMMIT`], [`err::SATS`]), is kept
/// ([`rq::MASKED`]) and concludes the request [`rq::SEALED`] (logged as its conclusion), which
/// `Settle` pays at once; nothing is opened. A release that is neither lands nothing, and the
/// request reopens ([`reopen`]) or expires unreleased. The seat account is only read.
fn release(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, req, seat] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    load_request(id, req)?;
    check_seat(seat, id)?;
    if d.len() != MASKED_LEN + TOKEN_LEN {
        return Err(BAD);
    }
    let masked: [u8; MASKED_LEN] = ix_arr(d, 0)?;
    let token: [u8; TOKEN_LEN] = ix_arr(d, MASKED_LEN)?;
    let (slot, _) = chain::clock()?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    let mut r = req.try_borrow_mut()?;
    if r[rq::STATE] != rq::COMMITTED {
        return Err(e(err::WRONG_STATE));
    }
    if r[rq::SEAT..rq::SEAT + 32] != *seat.address().as_array() {
        return Err(STATE);
    }
    before_release_end(&r, slot)?;
    seat_live(&seat.try_borrow()?, slot)?;
    if release::lock(&SolKeccak, &token) != arr::<32>(&r, rq::RELEASE_LOCK)? {
        return Err(e(err::LOCK));
    }
    // A sealed request: the masked secret opens the computation's commitment to it, and that
    // concludes it. Nothing is opened: the pad is the recipient's, sealed at `Commit`.
    if r[rq::ANSWER] == rq::ANSWER_SEALED {
        if !release::opens_masked(&SolKeccak, &masked, &arr(&r, rq::MASKED_COMMIT)?) {
            return Err(e(err::SATS));
        }
        wr(&mut r, rq::MASKED, &masked)?;
        r[rq::STATE] = rq::SEALED;
        wr(&mut r, rq::RESULT_SLOT, &slot.to_le_bytes())?;
        return request_event(event::CONCLUDED, &req_addr, &r, slot);
    }
    let secret = release::open(&SolKeccak, &masked, &arr(&r, rq::PAD)?, &arr(&r, rq::SATS_COMMIT)?).ok_or(e(err::SATS))?;
    r[rq::STATE] = rq::RELEASED;
    let suite = r[rq::SUITE];
    let t = tail_mut(&mut r)?;
    let mut x = t.readers;
    if !t.open.reveal(&SolSha, &mut x, &secret, suite) {
        return Err(STATE);
    }
    Ok(())
}

/// A request account split from one borrow of its data: the head (where response 0's query 0
/// result goes), the queries with their extractors, the open state, the result rows of response 0's
/// queries `1..`, and each response's entry.
struct Tail<'a> {
    head: &'a mut [u8],
    readers: Readers<'a>,
    open: &'a mut OpenState,
    rows: &'a mut [u8],
    entries: &'a mut [u8],
}

fn tail_mut(r: &mut [u8]) -> Result<Tail<'_>, ProgramError> {
    let n = tail::n_queries(r).ok_or(STATE)?;
    let requests = tail::n_requests(r).ok_or(STATE)?;
    let (head, rest) = r.split_at_mut(rq::HEAD_LEN);
    let (queries, rest) = rest.split_at_mut(tail::open(n) - rq::HEAD_LEN);
    let (open, rest) = rest.split_at_mut(core::mem::size_of::<OpenState>());
    let (ext, rest) = rest.split_at_mut(n * tail::EXT);
    let (spec, rest) = rest.split_at_mut(n * tail::EXT);
    let (rows, rest) = rest.split_at_mut_checked((n - 1) * rq::RESULT_ROW_LEN).ok_or(STATE)?;
    let entries = rest.get_mut(..requests * rq::ENTRY_LEN).ok_or(STATE)?;
    let queries: &[u8] = queries;
    Ok(Tail {
        head,
        readers: Readers {
            queries: pod_slice::<Query>(queries, n)?,
            ext: pod_slice_mut::<Extractor>(ext, n)?,
            spec: pod_slice_mut::<Extractor>(spec, n)?,
            requests: requests as u32,
        },
        open: pod_mut(open)?,
        rows,
        entries,
    })
}

/// Write a query's result into its row (`code u32, kind u8, len u8, zero u16, value [128]`), the
/// whole row: a row written for a response in a record that did not count is overwritten whole.
fn put_row(row: &mut [u8], res: &QueryResult<'_>) {
    let v = &res.value[..res.value.len().min(128)];
    row.fill(0);
    row[..4].copy_from_slice(&res.code.to_le_bytes());
    row[4] = res.kind;
    row[5] = v.len() as u8;
    row[8..8 + v.len()].copy_from_slice(v);
}

/// Where each response's values go as it ends ([`Put`]): response 0's query 0 in the head, its
/// queries `1..` in the rows, every later response's queries in the results account (`results`,
/// empty for a single request), and each response's entry.
fn put(head: &mut [u8], rows: &mut [u8], entries: &mut [u8], results: &mut [u8], n_queries: usize, p: Put<'_>) {
    match p {
        Put::Query { response: 0, k: 0, result } => {
            let v = &result.value[..result.value.len().min(128)];
            head[rq::RESULT_VALUE..rq::RESULT_VALUE + 128].fill(0);
            head[rq::RESULT_KIND] = result.kind;
            head[rq::RESULT_LEN] = v.len() as u8;
            head[rq::RESULT_VALUE..rq::RESULT_VALUE + v.len()].copy_from_slice(v);
        }
        Put::Query { response: 0, k, result } => put_row(&mut rows[(k - 1) * rq::RESULT_ROW_LEN..k * rq::RESULT_ROW_LEN], &result),
        Put::Query { response, k, result } => {
            let at = rq::RESULTS_HEAD + ((response as usize - 1) * n_queries + k) * rq::RESULT_ROW_LEN;
            if let Some(row) = results.get_mut(at..at + rq::RESULT_ROW_LEN) {
                put_row(row, &result);
            }
        }
        Put::Entry { response, code, query, date_unix, first_match } => {
            let at = response as usize * rq::ENTRY_LEN;
            if let Some(e) = entries.get_mut(at..at + rq::ENTRY_LEN) {
                e.fill(0);
                e[rq::ENTRY_CODE..rq::ENTRY_CODE + 4].copy_from_slice(&code.to_le_bytes());
                e[rq::ENTRY_QUERY] = query;
                e[rq::ENTRY_FLAGS] = rq::ENTRY_WHOLE | if first_match { rq::ENTRY_FIRST_MATCH } else { 0 };
                e[rq::ENTRY_DATE..rq::ENTRY_DATE + 8].copy_from_slice(&date_unix.to_le_bytes());
            }
        }
    }
}

/// Anyone, once the secret is out: open the next `budget` bytes of the committed buffer. Every
/// call advances, and opening concludes for every buffer `Commit` took
/// (`sol/client/tests/open_concludes.rs`), so a RELEASED request always reaches an outcome `Settle`
/// pays. A request of several requests names its results account last, where the values of
/// responses `1..` go.
fn open(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let (payer, req, buffer, results) = match a {
        [payer, req, buffer] => (payer, req, buffer, None),
        [payer, req, buffer, results] => (payer, req, buffer, Some(results)),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    signer(payer)?;
    load_request(id, req)?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    if d.len() != 4 {
        return Err(BAD);
    }
    let budget = u32::from_le_bytes(ix_arr(d, 0)?);
    let (slot, _) = chain::clock()?;
    let mut r = req.try_borrow_mut()?;
    // A released request settled unopened (after `OPEN_GRACE`) stays so: its escrow went back.
    if r[rq::STATE] != rq::RELEASED || r[rq::SETTLED] != 0 {
        return Err(e(err::WRONG_STATE));
    }
    check_buffer(id, &req_addr, &r, buffer)?;
    let n_requests = usize::from(r[rq::N_REQUESTS]);
    let mut res = match (n_requests > 1, results) {
        (false, None) => None,
        (true, Some(res)) => {
            check_results(id, &req_addr, &r, res)?;
            Some(res.try_borrow_mut()?)
        }
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    let n_records = rd_u32(&r, rq::N_RECORDS)?;
    let (check, over) = (r[rq::CHECK], r[rq::OVER] != 0);
    let n_queries = usize::from(r[rq::N_QUERIES]);
    let (progress, responses) = {
        let b = buffer.try_borrow()?;
        let Tail { head, mut readers, open, rows, entries } = tail_mut(&mut r)?;
        let results: &mut [u8] = res.as_deref_mut().unwrap_or(&mut []);
        let progress = open
            .open(&SolSha, &mut readers, &b[rq::BUFFER_RECORDS..], n_records, budget, check, over, |p| {
                put(head, rows, entries, results, n_queries, p)
            })
            .map_err(open_err)?;
        (progress, open.responses())
    };
    match progress {
        Progress::More => Ok(()),
        Progress::Done(outcome) => conclude(&mut r, res.as_deref_mut().unwrap_or(&mut []), &req_addr, outcome, responses, slot),
    }
}

/// The request's results account: the program's, at `create_with_seed(requester,
/// results_seed(request), program)`, of the length the request's counts give, its head the request
/// (`CreateRequest` took it).
fn check_results(id: &Address, req: &Address, r: &[u8], res: &AccountView) -> ProgramResult {
    let requester = Address::new_from_array(arr::<32>(r, rq::REQUESTER)?);
    derived(id, &requester, &rq::results_seed(req.as_array()), res).map_err(|_| STATE)?;
    if res.data_len() != rq::results_len(usize::from(r[rq::N_REQUESTS]), usize::from(r[rq::N_QUERIES]))
        || res.try_borrow()?[..rq::RESULTS_HEAD] != *req.as_array()
    {
        return Err(STATE);
    }
    Ok(())
}

fn open_err(x: OpenError) -> ProgramError {
    let _ = x;
    e(err::OPEN)
}

/// The request's outcome, and how many responses were read whole (`responses`): the entries past
/// them, written for responses in records that did not count, are zeroed, and so are their rows in
/// the results account (`results`, empty for a single request) and, with none whole, response 0's
/// values. Logged as the request's [`event::CONCLUDED`] event ([`request_event`]).
fn conclude(r: &mut [u8], results: &mut [u8], req: &Address, outcome: Outcome, responses: u32, slot: u64) -> ProgramResult {
    record_outcome(r, results, outcome, responses, slot)?;
    request_event(event::CONCLUDED, req, r, slot)
}

/// Log the request's [`event::REQUEST_TAG`] event of `kind`, `r` its data as the instruction left
/// it: `[REQUEST_TAG, body]` (`event::request_event`).
fn request_event(kind: u8, req: &Address, r: &[u8], slot: u64) -> ProgramResult {
    let (body, len) = event::request_event(r, kind, req.as_array(), slot).ok_or(STATE)?;
    chain::log_data(&[event::REQUEST_TAG, &body[..len]]);
    Ok(())
}

fn record_outcome(r: &mut [u8], results: &mut [u8], outcome: Outcome, responses: u32, slot: u64) -> ProgramResult {
    wr(r, rq::RESULT_SLOT, &slot.to_le_bytes())?;
    let whole = (responses as usize).min(usize::from(r[rq::N_REQUESTS]));
    r[rq::RESPONSES] = whole as u8;
    // The rows of responses `max(whole, 1)..` in the results account: a response that ended inside
    // a record that then failed wrote its values there (`put`), and nothing a reader takes may hold
    // the values of a response that did not count (review F8).
    if !results.is_empty() {
        let from = rq::RESULTS_HEAD + whole.saturating_sub(1) * usize::from(r[rq::N_QUERIES]) * rq::RESULT_ROW_LEN;
        results.get_mut(from..).ok_or(STATE)?.fill(0);
    }
    let first_match = {
        let Tail { head, rows, entries, .. } = tail_mut(r)?;
        entries.get_mut(whole * rq::ENTRY_LEN..).ok_or(STATE)?.fill(0);
        if whole == 0 {
            (head[rq::RESULT_KIND], head[rq::RESULT_LEN]) = (0, 0);
            head[rq::RESULT_VALUE..rq::RESULT_VALUE + 128].fill(0);
            rows.fill(0);
        }
        // Whether a response that counts took a value at its first occurrence.
        entries.chunks_exact(rq::ENTRY_LEN).take(whole).any(|e| e[rq::ENTRY_FLAGS] & rq::ENTRY_FIRST_MATCH != 0)
    };
    r[rq::FIRST_MATCH] = u8::from(first_match);
    match outcome {
        // Each response's values are already in place (`put`).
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
        // The server's `Date` too (I3): an authenticated "as of then, no such value". Which
        // response, of several.
        Outcome::Unanswered { code, query, response, date_unix, status: _ } => {
            r[rq::STATE] = rq::UNANSWERED;
            r[rq::RESULT_QUERY] = query;
            r[rq::RESULT_RESPONSE] = response.min(u32::from(u8::MAX)) as u8;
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

/// Pay out the escrow for the request's outcome once nothing can change it: [`payout`] of the
/// outcome, the one table of who is paid what (no escrowed amount goes from one party to another
/// unless only that party's deviation reaches the outcome, design §1, §2.4). The seat is paid
/// when its release landed and the request concluded, but for NO_ANSWER without the response check,
/// the outcome the chain cannot attribute among the server, the path and the seat, and for
/// INCOMPLETE; the prover's bond (posted at
/// `Commit` of a checked pool request) goes to the requester only on [`rq::FAULTED`], which nobody
/// but the submitter can reach. If the builders' account no longer takes a plain transfer (its
/// owner closed it or changed it), its share goes to the requester, so it never holds a settlement
/// up.
///
/// A committed request with no release by [`rq::release_end`] expires once its deadline has come
/// too (before it, [`reopen`] acts: past the release end, the two partition the slots). Under the
/// authenticated engine the seat endorsed the statement and nothing more was needed from the
/// prover: the silence is the serving seat's, logged against it ([`silent_event`],
/// [`rq::EXPIRED_SEAT_SILENT`]). Under the asymmetric engine the seat endorses before the prover's
/// proof of its garbling and releases only if it verifies, so the chain cannot tell a silent seat
/// from a failed proof: it logs nobody ([`rq::EXPIRED_UNRELEASED`]). An open request past its
/// deadline is [`rq::EXPIRED_UNCOMMITTED`]; so is one whose listed seats are all struck, at once,
/// since nothing can commit it.
///
/// The requester's part is paid only if `requester_token` is a DREGG account of the requester's
/// that takes a plain transfer ([`dregg::account_takes`]); with nothing owed it is not read at
/// all. Otherwise the part stays in the escrow, and `CloseRequest` delivers it (whatever the
/// escrow holds goes to the requester): a requester that closed or changed its token account
/// delays only its own refund, never the workers' fees (review 3.4).
///
/// A concluded request was concluded by the seat's release, so it settles at once and the seat's
/// owner is paid. A [`rq::RELEASED`] request waits for anyone to open its committed buffer to the
/// end, until [`rq::OPEN_GRACE`] past its release end: then it settles unopened and pays nobody,
/// both fees back to the requester and the bond to the prover. No outcome was computed, and the
/// party paid for one always could have: the seat's release carries the first `Open`, anyone sends
/// the rest, and nothing closes the buffer or the results account before settlement. So the seat,
/// paid for every concluded outcome but those that pay nobody, opens what pays it; the prover what
/// pays it.
///
/// Every settlement logs the request's [`event::SETTLED`] event ([`request_event`]), its state and
/// result code as settled.
///
/// `seat` must be a committed request's serving seat ([`rq::SEAT`]), and its account is not read:
/// the seat fee goes to the owner the request recorded at `Commit` ([`rq::SEAT_OWNER`]), whether
/// or not the seat has closed since (`CloseSeat`). It is named so that the settlement, and a
/// silence logged against the seat, is in the seat's own ledger. An uncommitted request has no
/// serving seat, and any account stands in.
fn settle(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [req, escrow, seat, prover_token, requester_token, owner_token, mint, token, builder_token] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !d.is_empty() {
        return Err(BAD);
    }
    load_request(id, req)?;
    // The wallet the request escrowed the builders' shares for (F3).
    let wallet = arr::<32>(&req.try_borrow()?, rq::BUILDER_WALLET)?;
    if builder_token.address() != &chain::builder_address(&wallet) {
        return Err(e(err::BUILDER));
    }
    let dec = dregg::dregg_decimals(mint)?;
    let (slot, _) = chain::clock()?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    let (expired, pay, submitter, owner, requester, nonce, bump) = {
        let mut r = req.try_borrow_mut()?;
        if r[rq::SETTLED] != 0 {
            return Err(e(err::WRONG_STATE));
        }
        check_escrow_at(id, &req_addr, &r, escrow)?;
        let committed = r[rq::STATE] != rq::OPEN;
        // The serving seat's owner, for a committed request; an uncommitted one has none.
        let owner = if committed {
            if r[rq::SEAT..rq::SEAT + 32] != *seat.address().as_array() {
                return Err(STATE);
            }
            Some(arr::<32>(&r, rq::SEAT_OWNER)?)
        } else {
            None
        };
        let deadline = rd_u64(&r, rq::DEADLINE_SLOT)?;
        let release_end = rq::release_end(rd_u64(&r, rq::COMMIT_BY)?);
        let submitter = arr::<32>(&r, rq::SUBMITTER)?;
        let mut state = r[rq::STATE];
        let mut expired = 0;
        match state {
            rq::OPEN => {
                if slot <= deadline && !rq::all_struck(&r) {
                    return Err(e(err::TOO_EARLY));
                }
                expired = rq::EXPIRED_UNCOMMITTED;
            }
            rq::COMMITTED => {
                // Before the deadline an unreleased commitment reopens instead (`reopen`).
                if slot <= release_end || slot < deadline {
                    return Err(e(err::TOO_EARLY));
                }
                // Silence after the seat's endorsement is the seat's only where nothing more was
                // needed from the prover: the commitment landed before the seat's own commit-by
                // slot, while it still waited with its token journaled, its key outliving the
                // window and the window counted from that slot.
                expired = if r[rq::ENGINE] == ENGINE_AUTHENTICATED { rq::EXPIRED_SEAT_SILENT } else { rq::EXPIRED_UNRELEASED };
            }
            // Released: anyone opens the committed buffer to its conclusion first, for a grace;
            // after it, unopened, nobody is paid (`payout` of RELEASED).
            rq::RELEASED => {
                if slot <= release_end.saturating_add(rq::OPEN_GRACE) {
                    return Err(e(err::TOO_EARLY));
                }
            }
            // Concluded, by the seat's release: nothing can change.
            _ => {}
        }
        if expired != 0 {
            state = rq::EXPIRED;
        }
        // What each party is paid, read from the unsettled account (`account::payout`, the one rule
        // the clients read too).
        let pay = payout(&r, state).ok_or(ProgramError::ArithmeticOverflow)?;
        if expired != 0 {
            r[rq::STATE] = state;
            wr(&mut r, rq::RESULT_CODE, &expired.to_le_bytes())?;
        }
        r[rq::SETTLED] = 1;
        wr(&mut r, rq::SETTLE_SLOT, &slot.to_le_bytes())?;
        request_event(event::SETTLED, &req_addr, &r, slot)?;
        let (requester, nonce, bump) = request_signer_parts(&r)?;
        (expired, pay, submitter, owner, requester, nonce, bump)
    };
    let seeds = [Seed::from(REQUEST_SEED), Seed::from(&requester), Seed::from(&nonce), Seed::from(&bump)];
    let sg = [Signer::from(&seeds)];
    let transfer = |to: &AccountView, amount: u64| dregg::transfer(token, escrow, mint, to, req, amount, dec, &sg);
    if expired == rq::EXPIRED_SEAT_SILENT {
        silent_event(&req_addr, seat.address());
    }
    // The builders' shares go to the requester if the builders' account no longer takes them.
    let to_builder = if pay.builders > 0 && dregg::account_takes(builder_token, &wallet)? { pay.builders } else { 0 };
    let to_requester = pay.requester + (pay.builders - to_builder);
    if to_builder > 0 {
        transfer(builder_token, to_builder)?;
    }
    if pay.prover > 0 {
        dregg::token_account(prover_token, Some(&submitter))?;
        transfer(prover_token, pay.prover)?;
    }
    if pay.seat > 0 {
        // A seat is paid only for a release, so only for a committed request, which has an owner.
        dregg::token_account(owner_token, Some(&owner.ok_or(STATE)?))?;
        transfer(owner_token, pay.seat)?;
    }
    // Otherwise it stays in the escrow, for `CloseRequest`.
    if to_requester > 0 && dregg::account_takes(requester_token, &requester)? {
        transfer(requester_token, to_requester)?;
    }
    Ok(())
}

/// Log the seat whose silence after its endorsement expired the request:
/// `[event::SILENT_TAG, request (32), seat (32)]`.
fn silent_event(req: &Address, seat: &Address) {
    let parts: [&[u8]; 3] = [event::SILENT_TAG, req.as_ref(), seat.as_ref()];
    chain::log_data(&parts);
}

/// A buffer's rent back to the key that made it (see `ix::CLOSE_BUFFER`). The request's own buffer
/// (the one its `Commit` took) waits for settlement; a sealed request's, closed by anyone but its
/// maker, for [`rq::CLOSE_GRACE`] past it too, so its recipient can read the records. A buffer the request does not hold (its head
/// zero, or the request's after `Reopen` ended its attempt) closes at once, by anyone once its
/// request is no longer open (committed with another buffer, expired, or gone), and by its maker
/// alone (`submitter` signing) while the request is open: a stranger cannot destroy a prover's
/// upload before its `Commit`. A template buffer closes here only untaken (its head zero), by its
/// maker alone; a request's template closes with the request ([`close_request`]), which a pool
/// prover reads it from until then.
fn close_buffer(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [req, buffer, submitter] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !d.is_empty() {
        return Err(BAD);
    }
    if own_template(id, req.address(), submitter.address(), buffer).is_ok() {
        if buffer.data_len() < rq::BUFFER_HEAD || arr::<32>(&buffer.try_borrow()?, 0)? != [0; 32] {
            return Err(e(err::IN_USE));
        }
        signer(submitter)?;
        return close_into(buffer, submitter);
    }
    // The rent goes only to the key that made the buffer for this request: its address is
    // `create_with_seed(submitter, buffer_seed(request), program)`.
    own_buffer(id, req.address(), submitter.address(), buffer).map_err(|_| STATE)?;
    if buffer.data_len() < rq::BUFFER_HEAD {
        return Err(STATE);
    }
    let head = arr::<32>(&buffer.try_borrow()?, 0)?;
    if head != *req.address().as_array() && head != [0; 32] {
        return Err(STATE);
    }
    if load_request(id, req).is_ok() {
        let mut r = req.try_borrow_mut()?;
        if r[rq::BUFFER..rq::BUFFER + 32] == *buffer.address().as_array() {
            if r[rq::SETTLED] == 0 || rd_u32(&r, rq::BUFFER_LEN)? == 0 {
                return Err(e(err::WRONG_STATE));
            }
            // A sealed request's records are its recipient's to read, and the program never
            // opened them: a stranger closes them only after the close grace past settlement,
            // as it closes the request ([`close_request`]); their maker at once.
            if r[rq::ANSWER] == rq::ANSWER_SEALED && !submitter.is_signer() {
                let (slot, _) = chain::clock()?;
                if slot <= rd_u64(&r, rq::SETTLE_SLOT)?.saturating_add(rq::CLOSE_GRACE) {
                    return Err(e(err::TOO_EARLY));
                }
            }
            wr(&mut r, rq::BUFFER_LEN, &0u32.to_le_bytes())?;
        } else if r[rq::STATE] == rq::OPEN && r[rq::SETTLED] == 0 && !submitter.is_signer() {
            return Err(SIGNER);
        }
    }
    close_into(buffer, submitter)
}

/// After settlement, by the requester at once (`closer` the requester, signing; a consumer
/// program signs by CPI), or by anyone after [`rq::CLOSE_GRACE`]: whatever the escrow still holds
/// (anyone may send it tokens) goes to the requester's token account (sol-review F8d), then the
/// escrow and the request close, their rent to whoever paid it at creation (`payer`), and a pool
/// request's template buffer and a batch's results account with them, their rent to `payer` too.
/// The grace leaves the
/// account to whoever reads it after settlement (a consumer's record of the answer, an escrow's
/// submission) before a stranger may take it away.
fn close_request(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [closer, req, escrow, requester_token, mint, token, payer, rest @ ..] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    load_request(id, req)?;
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
        // A pool request's template buffer (a self request has none), then a batch's results
        // account (a single request has none).
        let requester = Address::new_from_array(arr::<32>(&r, rq::REQUESTER)?);
        let (pool, batch) = (r[rq::MODE] == rq::MODE_POOL, r[rq::N_REQUESTS] > 1);
        if rest.len() != usize::from(pool) + usize::from(batch) {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        if pool {
            own_template(id, req.address(), &requester, &rest[0]).map_err(|_| STATE)?;
        }
        if batch {
            derived(id, &requester, &rq::results_seed(req.address().as_array()), &rest[usize::from(pool)]).map_err(|_| STATE)?;
        }
        request_signer_parts(&r)?
    };
    let seeds = [Seed::from(REQUEST_SEED), Seed::from(&r_req), Seed::from(&nonce), Seed::from(&bump)];
    let residue = rd_u64(&escrow.try_borrow()?, 64)?;
    if residue > 0 {
        dregg::token_account(requester_token, Some(&r_req))?;
        let dec = dregg::dregg_decimals(mint)?;
        dregg::transfer(token, escrow, mint, requester_token, req, residue, dec, &[Signer::from(&seeds)])?;
    }
    dregg::close_token_account(token, escrow, payer, req, &[Signer::from(&seeds)])?;
    for taken in rest.iter_mut() {
        close_into(taken, payer)?;
    }
    close_into(req, payer)
}

/// A committed request its serving seat did not release by its release end, before its deadline,
/// opens again for another attempt (`ix::REOPEN`; at or past the deadline [`settle`] expires it, so
/// past the release end exactly one of the two acts). Nothing from the ended attempt carries over:
///
/// * a bond the prover posted goes back to it (to `prover_token`, a DREGG account of the
///   submitter's): no release is not the prover's doing;
/// * every committed field is zeroed (submitter, serving seat, its owner, link key and appraisal,
///   engine, statement digest, SATS commitment, `R`, record count, pad, release lock, commit-by slot, buffer and its
///   length, commit slot, [`rq::OVER`]), [`rq::ATTEMPT`] counts one more (so the ended attempt's endorsements,
///   which name it, never commit again) and the request is [`rq::OPEN`], opened at this slot
///   ([`rq::OPENED_SLOT`]): a pool request's first listed prover has its window again, the
///   attempt's failure being the seat's;
/// * under the authenticated engine nothing more was needed from the prover after its commitment,
///   so the silence was the serving seat's: it is logged ([`silent_event`]) and the seat is struck
///   from the request ([`rq::STRUCK`]: `Commit` refuses it). Under the asymmetric engine (an
///   [`rq::ENGINES_ANY`] request, self-proving) a silent seat and a failed proof look alike, and
///   nobody is;
/// * the ended attempt's buffer is no longer the request's, and its maker closes it
///   ([`close_buffer`]); the seat's leaf stays marked.
///
/// No signer: the facts it acts on are the chain's own (the slot, no release).
fn reopen(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [req, escrow, prover_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !d.is_empty() {
        return Err(BAD);
    }
    load_request(id, req)?;
    let (slot, _) = chain::clock()?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    let (bond, submitter, silent_seat, requester, nonce, bump) = {
        let mut r = req.try_borrow_mut()?;
        if r[rq::STATE] != rq::COMMITTED || r[rq::SETTLED] != 0 {
            return Err(e(err::WRONG_STATE));
        }
        // `Release` lands through the release end itself.
        if slot <= rq::release_end(rd_u64(&r, rq::COMMIT_BY)?) {
            return Err(e(err::TOO_EARLY));
        }
        if slot >= rd_u64(&r, rq::DEADLINE_SLOT)? {
            return Err(e(err::DEADLINE));
        }
        let bond = if rq::bond_posted(&r).ok_or(STATE)? { rq::bond(&r).ok_or(STATE)? } else { 0 };
        if bond != 0 {
            check_escrow_at(id, &req_addr, &r, escrow)?;
        }
        let submitter = arr::<32>(&r, rq::SUBMITTER)?;
        let seat = arr::<32>(&r, rq::SEAT)?;
        let silent_seat = if r[rq::ENGINE] == ENGINE_AUTHENTICATED {
            let i = rq::seats(&r).and_then(|s| s.iter().position(|x| *x == seat)).ok_or(STATE)?;
            r[rq::STRUCK] |= 1 << i;
            Some(seat)
        } else {
            None
        };
        let attempt = rd_u32(&r, rq::ATTEMPT)?.checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
        wr(&mut r, rq::ATTEMPT, &attempt.to_le_bytes())?;
        for (at, n) in [
            (rq::SUBMITTER, 32),
            (rq::SEAT, 32),
            (rq::STATEMENT_DIGEST, 32),
            (rq::RESP_COMMIT, 32),
            (rq::SATS_COMMIT, 32),
            (rq::SEAT_OWNER, 32),
            (rq::SEAT_LINK_KEY, 32),
            (rq::APPRAISAL, wa::appraisal::LEN),
            (rq::PAD, 32),
            (rq::MASKED_COMMIT, 32),
            (rq::SEALED_PAD, rq::SEALED_PAD_LEN),
            (rq::BUFFER, 32),
            (rq::RELEASE_LOCK, 32),
            (rq::COMMIT_BY, 8),
            (rq::COMMIT_SLOT, 8),
            (rq::N_RECORDS, 4),
            (rq::BUFFER_LEN, 4),
        ] {
            r.get_mut(at..at + n).ok_or(STATE)?.fill(0);
        }
        r[rq::ENGINE] = 0;
        r[rq::SUITE] = 0;
        r[rq::OVER] = 0;
        wr(&mut r, rq::OPENED_SLOT, &slot.to_le_bytes())?;
        r[rq::STATE] = rq::OPEN;
        let (requester, nonce, bump) = request_signer_parts(&r)?;
        (bond, submitter, silent_seat, requester, nonce, bump)
    };
    if let Some(seat) = silent_seat {
        silent_event(&req_addr, &Address::new_from_array(seat));
    }
    if bond == 0 {
        return Ok(());
    }
    dregg::token_account(prover_token, Some(&submitter))?;
    let dec = dregg::dregg_decimals(mint)?;
    let seeds = [Seed::from(REQUEST_SEED), Seed::from(&requester), Seed::from(&nonce), Seed::from(&bump)];
    dregg::transfer(token, escrow, mint, prover_token, req, bond, dec, &[Signer::from(&seeds)])
}

// ---------------------------------------------------------------------------------------------
// Closing what is no longer used: rent back to whoever paid it.

/// The owner closes its seat, whenever it chooses: nothing anyone else created holds it up (review
/// 2.3). The account closes, its whole rent back to the owner. A request naming the seat is never
/// released after this (its seat is no longer a seat), so it expires as any unreleased request does
/// and returns its escrow to its requester; one the seat released before the close settles as
/// usual, its seat fee to the owner the request recorded at `Commit` ([`rq::SEAT_OWNER`]). The
/// address is never a seat again: only these contents address it, and they carry the seat's first
/// key, whose record stays ([`register_key`]).
fn close_seat(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [owner, seat] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(owner)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    check_seat(seat, id)?;
    if seat.try_borrow()?[st::OWNER..st::OWNER + 32] != *owner.address().as_array() {
        return Err(SIGNER);
    }
    close_into(seat, owner)
}
