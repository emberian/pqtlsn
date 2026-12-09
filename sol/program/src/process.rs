//! The instructions. Layouts: `pqtlsn_sol_wire::{account, ix}`; the request account's tail past
//! `account::request::HEAD_LEN` is [`tail`].

use crate::chain::{self, SolKeccak, SolSha};
use crate::open::{OpenError, OpenState, Outcome, Progress, QueryResult, Readers};
use crate::tail;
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
use pqtlsn_sol_wire::account::{request as rq, seats as st, *};
use pqtlsn_sol_wire::release::{self, SeatRelease, SHARE_LEN};
use pqtlsn_sol_wire::statement::{Release, Statement, ENGINE_ASYMMETRIC_SHARED, ENGINE_AUTHENTICATED_SHARED, STATEMENT_LEN};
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
    pub const ENGINE: u32 = 4;
    pub const SIGNATURE: u32 = 5;
    pub const LEAF_USED: u32 = 6;
    pub const ALREADY_RELEASED: u32 = 7;
    pub const QUORUM: u32 = 8;
    pub const SATS: u32 = 9;
    /// `Open` past the conclusion, or over records `Seal` would not have taken (unreachable for a
    /// sealed buffer: see `open::OpenState::open`).
    pub const OPEN: u32 = 11;
    pub const QUERY: u32 = 12;
    pub const TOO_EARLY: u32 = 13;
    pub const STALE: u32 = 14;
    // 15 retired (slashing).
    pub const FUNDS: u32 = 16;
    // 17 retired (a configuration).
    pub const WINDOW: u32 = 18;
    pub const SEAT_EXPIRED: u32 = 19;
    // 20 retired (the statement's slot, design D7).
    /// The pad and salt posted at `Commit` do not open the statement's pad commitment.
    pub const PAD: u32 = 21;
    /// The account to close is still referred to (a seat set with unsettled requests, or fees
    /// owed to a seat in its vault).
    pub const IN_USE: u32 = 22;
    /// The template's bytes do not hash to the template digest the request names.
    pub const TEMPLATE: u32 = 23;
    /// The request's terms do not fit its mode (a self-proving request with a prover fee, a bond or
    /// a claim window; a pool request with no claim window or no template bytes).
    pub const MODE: u32 = 24;
    /// The response buffer: a write past its end or after `Seal`, or a buffer that is not whole
    /// records with application-data headers at `Seal`.
    pub const BUFFER: u32 = 25;
    /// The request's policy (`account::request::REQUEST_SHAPE`, `DISCLOSURE`, `FACT_POLICY`): one
    /// this program does not know at creation, or at `Commit` a statement whose split, engine,
    /// seats or queries the policy does not allow (`account::request::policy_allows`); or a share
    /// released for a request that discloses only a fact.
    pub const POLICY: u32 = 26;
}

fn e(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

/// The TLS suite the program opens: `TLS_CHACHA20_POLY1305_SHA256`.
pub const SUITE_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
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
        ix::CREATE_SEAT_SET => create_seat_set(id, accounts, d),
        ix::ROTATE_SEAT_ROOT => rotate_seat_root(id, accounts, d),
        ix::CREATE_REQUEST => create_request(id, accounts, d),
        ix::CLAIM => claim(id, accounts, d),
        ix::COMMIT => commit(id, accounts, d),
        ix::RELEASE => release(id, accounts, d),
        ix::RECONSTRUCT => reconstruct(id, accounts, d),
        ix::WRITE => write(id, accounts, d),
        ix::SEAL => seal(id, accounts, d),
        ix::OPEN => open(id, accounts, d),
        ix::CLOSE_BUFFER => close_buffer(id, accounts, d),
        ix::SETTLE => settle(id, accounts, d),
        ix::CLOSE_REQUEST => close_request(id, accounts, d),
        ix::WITHDRAW_EARNED => withdraw_earned(id, accounts, d),
        ix::EXPIRE_SEAT => expire_seat(id, accounts, d),
        ix::CLOSE_SEAT_SET => close_seat_set(id, accounts, d),
        pqtlsn_sol_wire::fact::POST_FACT => fact::post_fact(id, accounts, d),
        pqtlsn_sol_wire::fact::FACT_RELEASE => fact::fact_release(id, accounts, d),
        _ => Err(BAD),
    }
}

// ---------------------------------------------------------------------------------------------
// Seat sets.

/// Move all of `from`'s lamports to `to` and close `from` (an account this program owns).
fn close_into(from: &mut AccountView, to: &mut AccountView) -> ProgramResult {
    let lamports = from.lamports();
    to.set_lamports(to.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    from.set_lamports(0);
    from.close()
}

/// Add `by` (`1` or `-1`) to the `u32` counter at `at`.
fn count(d: &mut [u8], at: usize, up: bool) -> ProgramResult {
    let v = rd_u32(d, at)?;
    let v = if up { v.checked_add(1) } else { v.checked_sub(1) }.ok_or(STATE)?;
    wr(d, at, &v.to_le_bytes())
}

fn create_seat_set(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [creator, set, vault, mint, token, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    let genesis: [u8; 32] = ix_arr(d, 0)?;
    let t = *d.get(32).ok_or(BAD)?;
    let n = *d.get(33).ok_or(BAD)?;
    if n == 0 || usize::from(n) > st::MAX || t == 0 || t > n || d.len() != 34 + st::ROW_LEN * usize::from(n) {
        return Err(BAD);
    }
    let rows = &d[34..];
    chain::dregg_decimals(mint)?;
    // The address is the digest of everything the set is created with: a set closed and made
    // again with other keys or owners lands elsewhere, and a closed set's tombstone keeps even
    // the same contents from coming back.
    let digest = st::digest(&SolKeccak, creator.address().as_array(), &genesis, t, rows).ok_or(BAD)?;
    let bump = create_pda(id, creator, set, &[SEATS_SEED, &digest], st::LEN, id)?;
    let vault_bump = create_pda(id, creator, vault, &[VAULT_SEED, set.address().as_ref()], chain::TOKEN_ACCOUNT_LEN, &chain::TOKEN_2022)?;
    chain::init_token_account(token, vault, mint, set.address())?;
    let set_addr = Address::new_from_array(*set.address().as_array());
    let mut s = set.try_borrow_mut()?;
    s[..8].copy_from_slice(&st::MAGIC);
    s[st::CREATOR..st::CREATOR + 32].copy_from_slice(creator.address().as_ref());
    s[st::DIGEST..st::DIGEST + 32].copy_from_slice(&digest);
    s[st::GENESIS..st::GENESIS + 32].copy_from_slice(&genesis);
    s[st::N] = n;
    s[st::T] = t;
    s[st::BUMP] = bump;
    s[st::VAULT_BUMP] = vault_bump;
    let (slot, _) = chain::clock()?;
    for k in 0..usize::from(n) {
        let src = &rows[st::ROW_LEN * k..st::ROW_LEN * (k + 1)];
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
    // The seat's owner only (sol-review F8e): a set's creator who is also a requester must not be
    // able to silence a seat that a committed request is waiting on.
    let at = st::seat(k);
    if s[at + st::OWNER..at + st::OWNER + 32] != *authority.address().as_array() {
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
    verify_pk(&seat_pk(s, k)?, msg, sig)
}

/// Verify `sig` under the Jorts key `pk` over `msg`; returns the leaf.
fn verify_pk(pk: &[u8; jorts::PK_LEN], msg: &[u8; 32], sig: &[u8]) -> Result<u32, ProgramError> {
    let sig: &[u8; jorts::SIG_LEN] = sig.try_into().map_err(|_| BAD)?;
    jorts::verify(&SolKeccak, pk, msg, sig).ok_or(e(err::SIGNATURE))
}

fn rotate_seat_root(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [set] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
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
    // A leaf that already signed a release cannot sign the rotation too (sol-review F8c).
    let leaf = verify_seat(&s, k, &msg, sig)? as usize;
    if s[at + st::LEAVES + leaf / 8] & (1 << (leaf % 8)) != 0 {
        return Err(e(err::LEAF_USED));
    }
    wr(&mut s, at + st::PK_SEED, &seed)?;
    wr(&mut s, at + st::PK_ROOT, &root)?;
    wr(&mut s, at + st::EPOCH, &epoch.wrapping_add(1).to_le_bytes())?;
    wr(&mut s, at + st::EXPIRY, &new_expiry.to_le_bytes())?;
    wr(&mut s, at + st::LEAVES, &[0u8; 128])?;
    seat_event(event::ROTATE, &Address::new_from_array(set_addr), &s, k)
}

fn seat_set_signer<'a>(bump: &'a [u8; 1], digest: &'a [u8; 32]) -> [Seed<'a>; 3] {
    [Seed::from(SEATS_SEED), Seed::from(digest), Seed::from(bump)]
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
    let (digest, bump) = {
        let s = set.try_borrow()?;
        (arr::<32>(&s, st::DIGEST)?, [s[st::BUMP]])
    };
    let seeds = seat_set_signer(&bump, &digest);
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
    let [payer, requester, req, escrow, set, requester_token, mint, token, _system] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    signer(requester)?;
    check(set, id, st::LEN, &st::MAGIC)?;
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
    match c.mode {
        // The requester is its own prover: nobody to pay or bond, nobody to exclude.
        rq::MODE_SELF if c.prover_fee == 0 && c.bond == 0 && c.claim_window == 0 => {}
        // A pool prover learns the request from the account: its bytes are required.
        rq::MODE_POOL if c.claim_window > 0 && !c.template_bytes.is_empty() => {}
        _ => return Err(e(err::MODE)),
    }
    // The policy: a shape and a disclosure this program knows, and under a fact a well-formed
    // predicate (nothing otherwise). Which engines and seat counts each combination runs with is
    // checked at `Commit` (`rq::policy_allows`).
    let fact_ok = match c.disclosure {
        rq::DISCLOSE_FULL => c.fact_policy == [0; rq::FACT_POLICY_LEN],
        rq::DISCLOSE_FACT => pqtlsn_sol_wire::fact::FactPolicy::from_bytes(&c.fact_policy).is_some(),
        _ => false,
    };
    if c.shape > rq::SHAPE_PROVER_TAIL || !fact_ok {
        return Err(e(err::POLICY));
    }
    if !c.template_bytes.is_empty() && digest::template_digest(&SolKeccak, c.template_bytes) != c.template {
        return Err(e(err::TEMPLATE));
    }
    let server_id = digest::server_id(&SolKeccak, c.server_name, &c.spki_sha256).ok_or(BAD)?;
    // Each query is copied into an aligned buffer and checked before anything is created.
    for q in c.query.chunks(rq::QUERY_SIZE) {
        let mut qbuf = [0u64; rq::QUERY_SIZE.div_ceil(8)];
        // SAFETY: `qbuf` is at least `QUERY_SIZE` bytes.
        let qbytes = unsafe { core::slice::from_raw_parts_mut(qbuf.as_mut_ptr().cast::<u8>(), rq::QUERY_SIZE) };
        qbytes.copy_from_slice(q);
        let query: &Query = pod_ref(qbytes)?;
        if query.validate().is_err() {
            return Err(e(err::QUERY));
        }
    }
    let (slot, _) = chain::clock()?;
    if c.deadline_slot <= slot {
        return Err(e(err::DEADLINE));
    }
    let (t, n) = {
        let mut s = set.try_borrow_mut()?;
        count(&mut s, st::OPEN_REQUESTS, true)?;
        (s[st::T], s[st::N])
    };
    let escrowed = c.seat_fee.checked_mul(u64::from(n)).and_then(|x| x.checked_add(c.prover_fee)).ok_or(ProgramError::ArithmeticOverflow)?;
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
    wr(&mut r, rq::SEAT_SET, set.address().as_ref())?;
    wr(&mut r, rq::SPKI_SHA256, &c.spki_sha256)?;
    wr(&mut r, rq::SERVER_ID, &server_id)?;
    wr(&mut r, rq::TEMPLATE, &c.template)?;
    r[rq::THRESHOLD] = t;
    wr(&mut r, rq::CREATED_SLOT, &slot.to_le_bytes())?;
    wr(&mut r, rq::DEADLINE_SLOT, &c.deadline_slot.to_le_bytes())?;
    wr(&mut r, rq::PROVER_FEE, &c.prover_fee.to_le_bytes())?;
    wr(&mut r, rq::SEAT_FEE, &c.seat_fee.to_le_bytes())?;
    wr(&mut r, rq::BOND, &c.bond.to_le_bytes())?;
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

/// A request account of this program: its length is the program's layout plus the template's
/// bytes it stores.
fn load_request(id: &Address, req: &AccountView) -> ProgramResult {
    if !req.owned_by(id) || req.data_len() < tail::len(1) {
        return Err(STATE);
    }
    let r = req.try_borrow()?;
    let n = usize::from(u16::from_le_bytes(arr(&r, rq::TEMPLATE_LEN)?));
    let q = tail::n_queries(&r).ok_or(STATE)?;
    if r[..8] != rq::MAGIC || r.len() != tail::len(q) + n {
        return Err(STATE);
    }
    Ok(())
}

/// Where a request's released shares are.
fn shares_at(r: &[u8]) -> Result<usize, ProgramError> {
    Ok(tail::shares(tail::n_queries(r).ok_or(STATE)?))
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
    let (slot, _) = chain::clock()?;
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
    wr(&mut r, rq::CLAIM_SLOT, &slot.to_le_bytes())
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
fn check_statement(id: &Address, req: &AccountView, r: &[u8], set: &[u8], s: &Statement, unix: i64) -> ProgramResult {
    let bad = || e(err::STATEMENT);
    s.check_chain_profile(id.as_array(), &arr(set, st::GENESIS)?).map_err(|_| bad())?;
    if s.request_account != *req.address().as_array()
        || s.submitter != arr::<32>(r, rq::SUBMITTER)?
        || s.server_id != arr::<32>(r, rq::SERVER_ID)?
        || s.template != arr::<32>(r, rq::TEMPLATE)?
        || s.release != Release::ChainOrdered
        || s.resp_commit != [0; 32]
        || s.binding != 0
        || s.suite != SUITE_CHACHA20_POLY1305_SHA256
        || s.seats != set[st::N]
        || s.threshold != set[st::T]
    {
        return Err(bad());
    }
    // Either engine: a prover that reads the answer before committing forges nothing (its records
    // open only under the secret the seats release after the commitment).
    if s.engine != ENGINE_AUTHENTICATED_SHARED && s.engine != ENGINE_ASYMMETRIC_SHARED {
        return Err(e(err::ENGINE));
    }
    // The request's policy: the statement's split is one its shape allows, and the combination of
    // shape, disclosure, engine, seats and queries is one that is implemented.
    let (shape, disclosure, n_queries) = (r[rq::REQUEST_SHAPE], r[rq::DISCLOSURE], r[rq::N_QUERIES]);
    if !rq::shape_allows(shape, s.split) || !rq::policy_allows(shape, disclosure, s.engine, s.seats, n_queries) {
        return Err(e(err::POLICY));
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
    let [submitter, req, set, buffer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(submitter)?;
    load_request(id, req)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    if d.len() != STATEMENT_LEN + 4 + 64 {
        return Err(BAD);
    }
    let s = Statement::from_bytes(&d[..STATEMENT_LEN]).map_err(|_| e(err::STATEMENT))?;
    let buffer_len = u32::from_le_bytes(ix_arr(d, STATEMENT_LEN)?);
    if buffer_len < 22 || buffer_len > rq::MAX_BUFFER {
        return Err(e(err::BUFFER));
    }
    // The prover's pad on the released secret: the seats hold shares of `SATS_0 xor pad`, so
    // none of them held the secret before this commitment; a pad that does not open the
    // statement's commitment is the prover's fault and lands nothing (sol-review-3 H1).
    let pad: [u8; 32] = ix_arr(d, STATEMENT_LEN + 4)?;
    let salt: [u8; 32] = ix_arr(d, STATEMENT_LEN + 36)?;
    // Under a fact no pad is ever posted: with it, the seat's share of `SATS_0 xor pad` would be
    // the secret, and the seat would read the response the fact keeps from it. Both fields zero.
    let fact = req.try_borrow()?.get(rq::DISCLOSURE).copied().ok_or(STATE)? == rq::DISCLOSE_FACT;
    if fact {
        if pad != [0; 32] || salt != [0; 32] {
            return Err(e(err::PAD));
        }
    } else if digest::pad_commitment(&SolKeccak, &pad, &salt) != s.pad_commit {
        return Err(e(err::PAD));
    }
    let (slot, unix) = chain::clock()?;
    {
        let r = req.try_borrow()?;
        // One commitment per request, under either engine: the seats' signatures name the
        // statement, which under chain order names no response, so the records sealed into this
        // buffer are the only ones a signature can ever open (see `ix::COMMIT`).
        if r[rq::STATE] != rq::CLAIMED || r[rq::SUBMITTER..rq::SUBMITTER + 32] != *submitter.address().as_array() || rd_u32(&r, rq::BUFFER_LEN)? != 0
        {
            return Err(e(err::WRONG_STATE));
        }
        if slot > rd_u64(&r, rq::CLAIM_SLOT)?.saturating_add(rd_u64(&r, rq::CLAIM_WINDOW)?) {
            return Err(e(err::WINDOW));
        }
        if r[rq::SEAT_SET..rq::SEAT_SET + 32] != *set.address().as_array() {
            return Err(STATE);
        }
        before_deadline(&r, slot)?;
        check_statement(id, req, &r, &set.try_borrow()?, &s, unix)?;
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
    wr(&mut r, rq::RELEASED_SEATS, &0u32.to_le_bytes())?;
    wr(&mut r, rq::STATEMENT_DIGEST, &digest)?;
    wr(&mut r, rq::SATS_COMMIT, &s.sats_commit)?;
    wr(&mut r, rq::SID, &s.sid)?;
    wr(&mut r, rq::PAD, &pad)?;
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
/// `R = Keccak-256(buffer)` and the record count are the commitment the seats release on.
fn seal(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [submitter, req, buffer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(submitter)?;
    load_request(id, req)?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    if !d.is_empty() {
        return Err(BAD);
    }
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
    before_deadline(&r, slot)?;
    check_buffer(id, &req_addr, &r, buffer)?;
    let (n_records, resp) = {
        let b = buffer.try_borrow()?;
        let records = &b[rq::BUFFER_HEAD..];
        (pqtlsn_sol_wire::records::tile(records).ok_or(e(err::BUFFER))?, SolKeccak.hashv(&[records]))
    };
    wr(&mut r, rq::RESP_COMMIT, &resp)?;
    wr(&mut r, rq::N_RECORDS, &n_records.to_le_bytes())?;
    wr(&mut r, rq::COMMIT_SLOT, &slot.to_le_bytes())?;
    r[rq::SEALED] = 1;
    r[rq::STATE] = rq::COMMITTED;
    Ok(())
}

/// The last slot a release or `Reconstruct` can land: the deadline, or the end of the release
/// window after the commitment if that is later ([`rq::release_end`]).
fn before_release_end(r: &[u8], slot: u64) -> ProgramResult {
    if slot > rq::release_end(rd_u64(r, rq::DEADLINE_SLOT)?, rd_u64(r, rq::COMMIT_SLOT)?) {
        return Err(e(err::DEADLINE));
    }
    Ok(())
}

/// Seat `k` releases its share. The signature is over the commitment stored now (statement
/// digest, response commitment, record count) and the share, so it is worth nothing for any other
/// commitment or share; the leaf is marked used. Taken until the release window ends and the
/// request settles, also after the secret is out: a seat slower than the first `t` is paid as they
/// are (U6), its share checked against the polynomial they define and marked in [`rq::WRONG`] if
/// it is off it.
fn release(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, req, set] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    load_request(id, req)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    if d.len() != 1 + SHARE_LEN + jorts::SIG_LEN {
        return Err(BAD);
    }
    let k = usize::from(d[0]);
    if k >= st::MAX {
        return Err(BAD);
    }
    let share: [u8; SHARE_LEN] = ix_arr(d, 1)?;
    let sig = &d[1 + SHARE_LEN..];
    let (slot, _) = chain::clock()?;
    let (msg, state) = {
        let r = req.try_borrow()?;
        let state = r[rq::STATE];
        if !matches!(state, rq::COMMITTED | rq::RELEASED | rq::FULFILLED | rq::UNANSWERED | rq::NO_ANSWER) || r[rq::SETTLED] != 0 {
            return Err(e(err::WRONG_STATE));
        }
        if r[rq::SEAT_SET..rq::SEAT_SET + 32] != *set.address().as_array() {
            return Err(STATE);
        }
        // A request that discloses only a fact never has its secret released.
        if r[rq::DISCLOSURE] != rq::DISCLOSE_FULL {
            return Err(e(err::POLICY));
        }
        before_release_end(&r, slot)?;
        if rd_u32(&r, rq::RELEASED_SEATS)? & (1 << k) != 0 {
            return Err(e(err::ALREADY_RELEASED));
        }
        let msg = SeatRelease {
            program_id: *id.as_array(),
            request: *req.address().as_array(),
            statement_digest: arr(&r, rq::STATEMENT_DIGEST)?,
            resp_commit: arr(&r, rq::RESP_COMMIT)?,
            n_records: rd_u32(&r, rq::N_RECORDS)?,
            seat: k as u8,
            share,
        }
        .digest(&SolKeccak);
        (msg, state)
    };
    {
        let mut s = set.try_borrow_mut()?;
        if k >= usize::from(s[st::N]) {
            return Err(BAD);
        }
        seat_live(&s, k, slot)?;
        let leaf = verify_seat(&s, k, &msg, sig)? as usize;
        let at = st::seat(k) + st::LEAVES + leaf / 8;
        if s[at] & (1 << (leaf % 8)) != 0 {
            return Err(e(err::LEAF_USED));
        }
        s[at] |= 1 << (leaf % 8);
    }
    let mut r = req.try_borrow_mut()?;
    let at = shares_at(&r)?;
    wr(&mut r, at + k * SHARE_LEN, &share)?;
    let m = rd_u32(&r, rq::RELEASED_SEATS)? | 1 << k;
    wr(&mut r, rq::RELEASED_SEATS, &m.to_le_bytes())?;
    if state != rq::COMMITTED {
        // After the secret: on the polynomial the reconstructing `t` define, or wrong.
        let (pts, n) = points(&r, rd_u32(&r, rq::RECONSTRUCTED)?)?;
        if release::interpolate_at(&pts[..n], k as u8 + 1) != Some(share) {
            let wrong = rd_u32(&r, rq::WRONG)? | 1 << k;
            wr(&mut r, rq::WRONG, &wrong.to_le_bytes())?;
        }
        return Ok(());
    }
    let t = u32::from(r[rq::THRESHOLD]);
    if m.count_ones() >= t {
        // The lowest `t` released shares; a wrong one among them leaves the request committed, and
        // `Reconstruct` names other `t`.
        let mut lowest = 0u32;
        let mut left = t;
        for i in 0..st::MAX as u32 {
            if left > 0 && m & (1 << i) != 0 {
                lowest |= 1 << i;
                left -= 1;
            }
        }
        let _ = try_release(&mut r, lowest, slot)?;
    }
    Ok(())
}

/// The released shares of the seats in `seats`, as interpolation points (seat `k` at `k + 1`).
fn points(r: &[u8], seats: u32) -> Result<([(u8, [u8; SHARE_LEN]); st::MAX], usize), ProgramError> {
    let mut pts = [(0u8, [0u8; SHARE_LEN]); st::MAX];
    let mut n = 0;
    let at = shares_at(r)?;
    for k in 0..st::MAX {
        if seats & (1 << k) != 0 {
            pts[n] = (k as u8, arr(r, at + k * SHARE_LEN)?);
            n += 1;
        }
    }
    Ok((pts, n))
}

/// Reconstruct the secret from the released shares in `seats` (exactly `t` of them), xor the pad
/// posted at commit; if it is the committed one, the request is released and its open state
/// keyed, and every other released share is checked against the polynomial those `t` define: one
/// off it is marked in [`rq::WRONG`] and not paid. `Ok(false)` if it is not the committed secret.
fn try_release(r: &mut [u8], seats: u32, slot: u64) -> Result<bool, ProgramError> {
    let released = rd_u32(r, rq::RELEASED_SEATS)?;
    if seats & !released != 0 || seats.count_ones() != u32::from(r[rq::THRESHOLD]) {
        return Err(e(err::QUORUM));
    }
    let (pts, n) = points(r, seats)?;
    let mut secret = release::reconstruct(&pts[..n]).ok_or(BAD)?;
    let pad = arr::<32>(r, rq::PAD)?;
    secret.iter_mut().zip(&pad).for_each(|(s, p)| *s ^= p);
    if digest::sats_commitment(&SolKeccak, &secret) != arr::<32>(r, rq::SATS_COMMIT)? {
        return Ok(false);
    }
    let mut wrong = 0u32;
    let at = shares_at(r)?;
    for k in 0..st::MAX {
        if released & !seats & (1 << k) != 0 && release::interpolate_at(&pts[..n], k as u8 + 1) != Some(arr(r, at + k * SHARE_LEN)?) {
            wrong |= 1 << k;
        }
    }
    wr(r, rq::WRONG, &wrong.to_le_bytes())?;
    wr(r, rq::RECONSTRUCTED, &seats.to_le_bytes())?;
    r[rq::STATE] = rq::RELEASED;
    let _ = slot;
    let t = tail_mut(r)?;
    let mut x = t.readers;
    t.open.reveal(&SolSha, &mut x, &secret);
    Ok(true)
}

/// Anyone: reconstruct from the `t` released shares named, when the lowest `t` did not give the
/// committed secret (a seat released a wrong share).
fn reconstruct(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, req] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(payer)?;
    load_request(id, req)?;
    if d.len() != 4 {
        return Err(BAD);
    }
    let seats = u32::from_le_bytes(ix_arr(d, 0)?);
    let (slot, _) = chain::clock()?;
    let mut r = req.try_borrow_mut()?;
    if r[rq::STATE] != rq::COMMITTED {
        return Err(e(err::WRONG_STATE));
    }
    before_release_end(&r, slot)?;
    if try_release(&mut r, seats, slot)? {
        Ok(())
    } else {
        Err(e(err::SATS))
    }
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
    if r[rq::STATE] != rq::RELEASED {
        return Err(e(err::WRONG_STATE));
    }
    check_buffer(id, &req_addr, &r, buffer)?;
    let n_records = rd_u32(&r, rq::N_RECORDS)?;
    let progress = {
        let b = buffer.try_borrow()?;
        let Tail { head, mut readers, open, rows } = tail_mut(&mut r)?;
        open.open(&SolSha, &mut readers, &b[rq::BUFFER_HEAD..], n_records, budget, |k, res| put_result(head, rows, k, &res)).map_err(open_err)?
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
    }
}

// ---------------------------------------------------------------------------------------------
// Settlement.

/// Pay out the escrow for the request's outcome once nothing can change it, or reopen a pool
/// request whose claim lapsed. No escrowed amount goes from one party to another unless only that
/// party's deviation reaches the outcome (design §1, §2.4):
///
/// | outcome | prover fee | seat fees | bond |
/// |---|---|---|---|
/// | [`rq::FULFILLED`], [`rq::UNANSWERED`] | prover | each correct release | prover |
/// | [`rq::NO_ANSWER`] | requester | each correct release | prover |
/// | [`rq::EXPIRED_SEATS_SILENT`] | requester | requester | prover |
/// | [`rq::EXPIRED_UNCOMMITTED`] | requester | requester | prover |
///
/// "Each correct release" is every seat whose release landed by [`rq::release_end`] and is on the
/// polynomial of the secret ([`rq::WRONG`] clear), before or after the secret was out; every seat
/// fee not paid returns to the requester. A concluded request therefore settles after its release
/// window, or at once when every seat has released.
///
/// A [`rq::RELEASED`] request waits until anyone opens its sealed buffer to the end.
///
/// A pool request still claimed when its claim window ends with nothing sealed, before its
/// deadline, reopens: the bond goes back to the prover, a buffer it began is an orphan its creator
/// gets back by `CloseBuffer`, and any prover may claim it again.
fn settle(id: &Address, a: &mut [AccountView], _d: &[u8]) -> ProgramResult {
    let [req, escrow, set, vault, prover_token, requester_token, mint, token] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    load_request(id, req)?;
    check(set, id, st::LEN, &st::MAGIC)?;
    let dec = chain::dregg_decimals(mint)?;
    let (slot, _) = chain::clock()?;
    let req_addr = Address::new_from_array(*req.address().as_array());
    let n_seats = usize::from(set.try_borrow()?[st::N]);
    let all = (1u32 << n_seats) - 1;
    let mut reopen = false;
    let (state, expired, prover_fee, seat_fee, bond, submitter, requester, nonce, bump, paid) = {
        let mut r = req.try_borrow_mut()?;
        if r[rq::SETTLED] != 0 {
            return Err(e(err::WRONG_STATE));
        }
        if r[rq::SEAT_SET..rq::SEAT_SET + 32] != *set.address().as_array() {
            return Err(STATE);
        }
        check_escrow_at(id, &req_addr, &r, escrow)?;
        let deadline = rd_u64(&r, rq::DEADLINE_SLOT)?;
        let released = rd_u32(&r, rq::RELEASED_SEATS)?;
        let commit = rd_u64(&r, rq::COMMIT_SLOT)?;
        let submitter = arr::<32>(&r, rq::SUBMITTER)?;
        let bond = if submitter != [0; 32] { rd_u64(&r, rq::BOND)? } else { 0 };
        let mut state = r[rq::STATE];
        let mut expired = 0;
        match state {
            rq::OPEN | rq::CLAIMED => {
                let window_over = slot > rd_u64(&r, rq::CLAIM_SLOT)?.saturating_add(rd_u64(&r, rq::CLAIM_WINDOW)?);
                // A pool claim that lapsed with nothing sealed reopens, whether or not an upload
                // began (its buffer is then an orphan its creator closes at once).
                if state == rq::CLAIMED && r[rq::MODE] == rq::MODE_POOL && window_over && slot <= deadline {
                    reopen = true;
                } else if slot <= deadline {
                    return Err(e(err::TOO_EARLY));
                } else {
                    expired = rq::EXPIRED_UNCOMMITTED;
                }
            }
            rq::COMMITTED => {
                if slot <= rq::release_end(deadline, commit) {
                    return Err(e(err::TOO_EARLY));
                }
                // Under a fact the seats sign only what the submitter posted: with nothing posted,
                // no seat was silent.
                let silent = if r[rq::DISCLOSURE] == rq::DISCLOSE_FACT && r[rq::FACT_POSTED] == 0 { 0 } else { all & !released };
                wr(&mut r, rq::SILENT, &silent.to_le_bytes())?;
                expired = rq::EXPIRED_SEATS_SILENT;
            }
            // Released: anyone opens the sealed buffer to its conclusion first.
            rq::RELEASED => return Err(e(err::TOO_EARLY)),
            // Concluded: later seats may still release (and be paid) until the window ends.
            _ => {
                if slot <= rq::release_end(deadline, commit) && released & all != all {
                    return Err(e(err::TOO_EARLY));
                }
            }
        }
        if reopen {
            r[rq::STATE] = rq::OPEN;
            wr(&mut r, rq::SUBMITTER, &[0; 32])?;
            wr(&mut r, rq::CLAIM_SLOT, &0u64.to_le_bytes())?;
            // Everything `Commit` set: the next claimant commits afresh.
            r[rq::ENGINE] = 0;
            for at in [rq::BUFFER, rq::STATEMENT_DIGEST, rq::SATS_COMMIT, rq::SID, rq::PAD] {
                wr(&mut r, at, &[0; 32])?;
            }
            wr(&mut r, rq::BUFFER_LEN, &0u32.to_le_bytes())?;
        } else {
            if expired != 0 {
                state = rq::EXPIRED;
                r[rq::STATE] = state;
                wr(&mut r, rq::RESULT_CODE, &expired.to_le_bytes())?;
            }
            r[rq::SETTLED] = 1;
        }
        let (requester, nonce, bump) = request_signer_parts(&r)?;
        // Paid: the seats whose share was on the polynomial of the secret, once there was one.
        let paid = if matches!(expired, rq::EXPIRED_SEATS_SILENT | rq::EXPIRED_UNCOMMITTED) { 0 } else { released & all & !rd_u32(&r, rq::WRONG)? };
        (state, expired, rd_u64(&r, rq::PROVER_FEE)?, rd_u64(&r, rq::SEAT_FEE)?, bond, submitter, requester, nonce, bump, paid)
    };
    let seeds = [Seed::from(REQUEST_SEED), Seed::from(&requester), Seed::from(&nonce), Seed::from(&bump)];
    let sg = [Signer::from(&seeds)];
    let pay = |to: &AccountView, amount: u64| if amount == 0 { Ok(()) } else { chain::transfer(token, escrow, mint, to, req, amount, dec, &sg) };
    if reopen {
        chain::check_token_account(prover_token, &submitter)?;
        return pay(prover_token, bond);
    }
    if expired == rq::EXPIRED_SEATS_SILENT {
        silent_event(&req_addr, set.address(), &req.try_borrow()?);
    }
    // Settled: the request no longer needs its seat set.
    count(&mut set.try_borrow_mut()?, st::OPEN_REQUESTS, false)?;
    let to_prover = match state {
        rq::FULFILLED | rq::UNANSWERED => prover_fee.checked_add(bond).ok_or(ProgramError::ArithmeticOverflow)?,
        _ => bond,
    };
    let to_seats = seat_fee.checked_mul(u64::from(paid.count_ones())).ok_or(ProgramError::ArithmeticOverflow)?;
    // The rest of the escrow as funded: the prover fee and seat fees not paid, a forfeited bond.
    let funded = seat_fee
        .checked_mul(n_seats as u64)
        .and_then(|x| x.checked_add(prover_fee))
        .and_then(|x| x.checked_add(bond))
        .ok_or(ProgramError::ArithmeticOverflow)?;
    let to_requester = funded - to_prover - to_seats;
    if to_prover > 0 {
        chain::check_token_account(prover_token, &submitter)?;
        pay(prover_token, to_prover)?;
    }
    if to_seats > 0 {
        check_vault(id, set, vault)?;
        pay(vault, to_seats)?;
        let mut s = set.try_borrow_mut()?;
        for i in 0..n_seats {
            if paid & (1 << i) != 0 {
                let at = st::seat(i) + st::EARNED;
                let v = rd_u64(&s, at)?.checked_add(seat_fee).ok_or(ProgramError::ArithmeticOverflow)?;
                wr(&mut s, at, &v.to_le_bytes())?;
            }
        }
    }
    chain::check_token_account(requester_token, &requester)?;
    pay(requester_token, to_requester)
}

/// Log the seats that had not released when the request expired as theirs:
/// `[pqtlsn/silent, request (32), seat_set (32), silent (4, LE)]`.
fn silent_event(req: &Address, set: &Address, r: &[u8]) {
    let silent = r.get(rq::SILENT..rq::SILENT + 4).unwrap_or(&[0; 4]);
    let parts: [&[u8]; 4] = [SILENT_EVENT, req.as_ref(), set.as_ref(), silent];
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
    // request), or one whose request is gone.
    if load_request(id, req).is_ok() {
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

/// After settlement, by the requester (a consumer program signs by CPI): whatever the escrow still
/// holds (anyone may send it tokens) goes to the requester's token account (sol-review F8d), then
/// the escrow and the request close, their rent to whoever paid it at creation.
fn close_request(id: &Address, a: &mut [AccountView], _d: &[u8]) -> ProgramResult {
    let [requester, req, escrow, requester_token, mint, token, payer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(requester)?;
    load_request(id, req)?;
    let (r_req, nonce, bump) = {
        let r = req.try_borrow()?;
        if r[rq::SETTLED] == 0 {
            return Err(e(err::WRONG_STATE));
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
    if r_req != *requester.address().as_array() {
        return Err(SIGNER);
    }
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

/// The creator closes a seat set nothing refers to: no unsettled request and no seat with fees
/// left in the vault. What the vault still holds (tokens anyone sent it) goes to the creator's
/// token account; the set's account shrinks to the [`st::CLOSED_MAGIC`] tombstone, the rest of its
/// rent and the vault's back to the creator.
fn close_seat_set(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [creator, set, vault, creator_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    signer(creator)?;
    if !d.is_empty() {
        return Err(BAD);
    }
    check(set, id, st::LEN, &st::MAGIC)?;
    check_vault(id, set, vault)?;
    let dec = chain::dregg_decimals(mint)?;
    let (digest, bump) = {
        let s = set.try_borrow()?;
        if s[st::CREATOR..st::CREATOR + 32] != *creator.address().as_array() {
            return Err(SIGNER);
        }
        if rd_u32(&s, st::OPEN_REQUESTS)? != 0 {
            return Err(e(err::IN_USE));
        }
        for k in 0..usize::from(s[st::N]) {
            if rd_u64(&s, st::seat(k) + st::EARNED)? != 0 {
                return Err(e(err::IN_USE));
            }
        }
        (arr::<32>(&s, st::DIGEST)?, [s[st::BUMP]])
    };
    let creator_key = *creator.address().as_array();
    let seeds = seat_set_signer(&bump, &digest);
    let residue = rd_u64(&vault.try_borrow()?, 64)?;
    if residue > 0 {
        chain::check_token_account(creator_token, &creator_key)?;
        chain::transfer(token, vault, mint, creator_token, set, residue, dec, &[Signer::from(&seeds)])?;
    }
    chain::close_token_account(token, vault, creator, set, &[Signer::from(&seeds)])?;
    // A tombstone, not a close: the address stays taken, so no set is ever made at it again.
    set.resize(st::CLOSED_LEN)?;
    set.try_borrow_mut()?.copy_from_slice(&st::CLOSED_MAGIC);
    let keep = Rent::get()?.try_minimum_balance(st::CLOSED_LEN)?;
    let back = set.lamports().checked_sub(keep).ok_or(STATE)?;
    set.set_lamports(keep);
    creator.set_lamports(creator.lamports().checked_add(back).ok_or(ProgramError::ArithmeticOverflow)?);
    Ok(())
}
