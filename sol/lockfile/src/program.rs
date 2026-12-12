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
use pqtlsn_registry_sentry::layout::artifact as A;
use pqtlsn_sol_program::chain::{SolKeccak, SolSha};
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
        7 => sweep(id, a, d),
        8 => reuse(id, a, d),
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
    // The sentry: an account in its layout, of the program that owns it.
    if pqtlsn_registry_sentry::SentryView::new(&sentry.try_borrow()?).is_none() {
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
    let [att, sentry, request, results, escrow, requester_token, mint, token] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    attestation_ok(id, att)?;
    let mut c = crate::Cur(d);
    let index = usize::from(c.u16().map_err(no)?);
    let (response, digests, rest) = pqtlsn_registry_sentry::at_of(c.0).ok_or(no(refuse::EVIDENCE))?;
    crate::Cur(rest).end().map_err(no)?;
    let (krate, version) = entry_names(att, index)?;
    sentry_ok(att, sentry, pqtlsn_registry_sentry::SOURCE_CRATES_IO)?;
    request_ok(request)?;
    let (r, requester) = {
        let a = att.try_borrow()?;
        let c = sentry.try_borrow()?;
        let s = sentry_view(&c)?;
        let template = pqtlsn_registry_sentry::template_digest(
            &SolKeccak,
            pqtlsn_registry_sentry::SOURCE_CRATES_IO,
            s.name(),
            krate.as_slice(),
            version.as_slice(),
        )
        .ok_or(no(refuse::EVIDENCE))?;
        let terms = pqtlsn_registry_sentry::Terms {
            source: pqtlsn_registry_sentry::SOURCE_CRATES_IO,
            server_ids: s.server_ids(),
            accept: View(&a).accept(),
            root: pqtlsn_sol_wire::deployment::ATTEST_ROOT,
            template,
            template_kept: pqtlsn_registry_sentry::template_digest_at(
                &SolKeccak,
                pqtlsn_registry_sentry::SOURCE_CRATES_IO,
                s.name(),
                krate.as_slice(),
                version.as_slice(),
                false,
            )
            .ok_or(no(refuse::EVIDENCE))?,
            krate: krate.as_slice(),
            version: version.as_slice(),
        };
        let max_age = u64::from(s.max_age());
        let now = u64::try_from(Clock::get()?.unix_timestamp).unwrap_or(0);
        let rd = request.try_borrow()?;
        let res = results_of(results)?;
        let at = pqtlsn_registry_sentry::At { index: response, digests, results: as_results(results, res.as_deref()) };
        let r = pqtlsn_registry_sentry::reading_of(&SolKeccak, &SolSha, &rd, *request.address().as_array(), &terms, &at, now, Some(max_age))
            .map_err(|c| no(fill_refusal(c)))?;
        let requester: [u8; 32] = rd[account::request::REQUESTER..account::request::REQUESTER + 32].try_into().map_err(|_| no(refuse::EVIDENCE))?;
        (r, requester)
    };
    let bump = escrow_check(id, att, escrow)?;
    let f = crate::fill(&mut att.try_borrow_mut()?, index, &r, Some(&requester), slot()?).map_err(no)?;
    if f.pay > 0 {
        dregg::token_account(requester_token, Some(&requester)).map_err(|_| no(refuse::TOKEN))?;
        pay_out(att, escrow, mint, requester_token, token, bump, f.pay)?;
    }
    Ok(())
}

/// The code `Fill` refuses with for the sentry's refusal `c`: the attestation's own for a seat or
/// prover its lists do not accept, else [`refuse::EVIDENCE`] (the sentry's code is in the log).
fn fill_refusal(c: u32) -> u32 {
    use pqtlsn_registry_sentry::refuse as rs;
    match c {
        rs::SEAT => refuse::SEAT,
        rs::IMAGE => refuse::IMAGE,
        rs::PLATFORM => refuse::PLATFORM,
        rs::FLOOR => refuse::FLOOR,
        rs::PROVER => refuse::PROVER,
        _ => refuse::EVIDENCE,
    }
}

/// `Reuse`: count the first or latest reading of the attestation's sentry's artifact of the entry,
/// while POSTING, unpaid.
fn reuse(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [att, artifact] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    attestation_ok(id, att)?;
    let mut c = crate::Cur(d);
    let index = usize::from(c.u16().map_err(no)?);
    let which = c.u8().map_err(no)?;
    c.end().map_err(no)?;
    let sentry_program = Address::new_from_array(a32(att, L::SENTRY_PROGRAM)?);
    if !artifact.owned_by(&sentry_program) {
        return Err(no(refuse::SENTRY));
    }
    let r = {
        let o = artifact.try_borrow()?;
        let a = att.try_borrow()?;
        let v = View(&a);
        let e = v.entry(index).ok_or(no(refuse::INDEX))?;
        if o.len() < A::NAMES || o[..8] != A::MAGIC || o[A::SENTRY..A::SENTRY + 32] != v.a32(L::SENTRY) {
            return Err(no(refuse::SENTRY));
        }
        if pqtlsn_registry_sentry::artifact_names(&o) != Some((e.krate, e.version)) {
            return Err(no(refuse::SUBJECT));
        }
        match which {
            0 | 1 => pqtlsn_registry_sentry::kept_reading(&o, which == 1).ok_or(no(refuse::SUBJECT))?,
            _ => return Err(no(refuse::SUBJECT)),
        }
    };
    crate::fill(&mut att.try_borrow_mut()?, index, &r, None, slot()?).map_err(no)?;
    Ok(())
}

/// Entry `index`'s crate and version, copied out of the attestation.
fn entry_names(att: &AccountView, index: usize) -> Result<(Name, Name), ProgramError> {
    let a = att.try_borrow()?;
    let e = View(&a).entry(index).ok_or(no(refuse::INDEX))?;
    Ok((Name::of(e.krate)?, Name::of(e.version)?))
}

/// A request's results account's data, if it is the base program's (a list's later responses are
/// read from it; `account::response` takes it only at the address derived for the request).
fn results_of(results: &AccountView) -> Result<Option<pinocchio::account::Ref<'_, [u8]>>, ProgramError> {
    let sol = Address::new_from_array(pqtlsn_sol_wire::deployment::BASE_PROGRAM);
    Ok(if results.owned_by(&sol) { Some(results.try_borrow()?) } else { None })
}

/// The results account `results` as `account::response` reads it: its address and, if it is the
/// base program's, its data (`data`, from [`results_of`]).
fn as_results<'a>(results: &AccountView, data: Option<&'a [u8]>) -> account::Results<'a> {
    account::Results { address: *results.address().as_array(), data: data.unwrap_or(&[]) }
}

/// A crate or version name, at most 64 bytes, copied.
struct Name([u8; 64], usize);

impl Name {
    fn of(b: &[u8]) -> Result<Self, ProgramError> {
        let mut n = [0u8; 64];
        n.get_mut(..b.len()).ok_or(no(refuse::ACCOUNT))?.copy_from_slice(b);
        Ok(Self(n, b.len()))
    }
    fn as_slice(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

/// `sentry` is the attestation's sentry of `source` (its crates.io sentry, or its OSV sentry), an
/// account of the attestation's sentry program in the sentry's layout.
fn sentry_ok(att: &AccountView, sentry: &AccountView, source: u8) -> ProgramResult {
    let want = a32(att, if source == pqtlsn_registry_sentry::SOURCE_OSV { L::OSV_SENTRY } else { L::SENTRY })?;
    if want == [0; 32] {
        return Err(no(refuse::KIND));
    }
    let sentry_program = Address::new_from_array(a32(att, L::SENTRY_PROGRAM)?);
    if sentry.address().as_array() != &want || !sentry.owned_by(&sentry_program) || sentry_view(&sentry.try_borrow()?)?.source() != source {
        return Err(no(refuse::SENTRY));
    }
    Ok(())
}

/// The sentry in bytes `c`, checked by [`pqtlsn_registry_sentry::SentryView::new`].
fn sentry_view(c: &[u8]) -> Result<pqtlsn_registry_sentry::SentryView<'_>, ProgramError> {
    pqtlsn_registry_sentry::SentryView::new(c).ok_or(no(refuse::SENTRY))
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
    let now = slot()?;
    // The watch pool is the keepers' until the watch ends. Not in the slot the attestation was
    // created in: an attestation made again at this address then has a later created slot, and
    // its flags other addresses than this one's, which stay (review F4).
    if crate::watch_reserve(&att.try_borrow()?, now) > 0 || View(&att.try_borrow()?).u64(L::CREATED_SLOT) >= now {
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

/// A slice descriptor as `sol_keccak256` reads them.
#[repr(C)]
struct Slice {
    ptr: *const u8,
    len: u64,
}

/// The SBF heap region (the runtime maps 32 KiB of it for every program; this one allocates
/// nothing, so nothing else uses it): room for the piece list of an OSV batch's template, which no
/// stack frame holds.
const HEAP: usize = pinocchio::entrypoint::HEAP_START_ADDRESS as usize;
const HEAP_SLICES: usize = 32 * 1024 / core::mem::size_of::<Slice>();

/// The template digest of an OSV batch reading of entries `first .. first + n` of the attestation at
/// `host` (`pqtlsn_registry_sentry::osv_batch_template`), hashed in one `sol_keccak256` over a piece
/// list kept in the heap region. `None` for a batch the sentry crate refuses or one of more pieces
/// than the region holds.
#[inline(never)]
fn batch_template(v: &View<'_>, first: usize, n: usize, host: &[u8]) -> Option<[u8; 32]> {
    let names = v.names(first, n)?;
    let (mut head, mut len) = ([0u8; pqtlsn_registry_sentry::MAX_BATCH_HEAD], [0u8; 4]);
    let base = HEAP as *mut Slice;
    let (mut k, mut over) = (0usize, false);
    pqtlsn_registry_sentry::osv_batch_template(host, names, &mut head, &mut len, |p| {
        if k < HEAP_SLICES {
            // SAFETY: `base + k` is inside the heap region (k < HEAP_SLICES), which this program
            // never allocates from; `Slice` is plain data, and `p` outlives the hash below (it
            // borrows the attestation, `head`, `len` or a static).
            unsafe { base.add(k).write(Slice { ptr: p.as_ptr(), len: p.len() as u64 }) };
            k += 1;
        } else {
            over = true;
        }
    })?;
    if over {
        return None;
    }
    let mut out = [0u8; 32];
    // SAFETY: `base[..k]` are valid slice descriptors for the duration of the call; `out` is 32 bytes.
    unsafe { pinocchio::syscalls::sol_keccak256(base as *const u8, k as u64, out.as_mut_ptr()) };
    Some(out)
}

/// The OSV batch reading `request` of entries `first .. first + n` under the attestation's OSV
/// sentry's keys and its lists: the reading, and `f`'s
/// answer over the request's bytes (each entry's first advisory id).
#[inline(never)]
fn batch<T>(
    att: &AccountView,
    source: &AccountView,
    request: &AccountView,
    first: usize,
    n: usize,
    f: impl FnOnce(&pqtlsn_registry_sentry::Batch, &[u8]) -> Result<T, ProgramError>,
) -> Result<T, ProgramError> {
    use pqtlsn_registry_sentry as rs;
    sentry_ok(att, source, rs::SOURCE_OSV)?;
    request_ok(request)?;
    let a = att.try_borrow()?;
    let v = View(&a);
    let c = source.try_borrow()?;
    let s = sentry_view(&c)?;
    let template = batch_template(&v, first, n, s.name()).ok_or(no(refuse::EVIDENCE))?;
    let terms = rs::Terms {
        source: rs::SOURCE_OSV,
        server_ids: s.server_ids(),
        accept: v.accept(),
        root: pqtlsn_sol_wire::deployment::ATTEST_ROOT,
        template,
        // An OSV batch reading is one request.
        template_kept: template,
        krate: &[],
        version: &[],
    };
    let now = u64::try_from(Clock::get()?.unix_timestamp).unwrap_or(0);
    let r = request.try_borrow()?;
    let b = rs::batch_of(&r, *request.address().as_array(), &terms, now, n).map_err(|_| no(refuse::EVIDENCE))?;
    f(&b, &r)
}

/// The evidence `request` offers for a yank of entry (crate, version): a crates.io reading under the
/// attestation's sentry's keys and lists, the template recomputed here.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn yank_evidence(
    att: &AccountView,
    source: &AccountView,
    request: &AccountView,
    results: &AccountView,
    (response, digests): (usize, &[[u8; 32]]),
    krate: &[u8],
    version: &[u8],
) -> Result<crate::Evidence, ProgramError> {
    use pqtlsn_registry_sentry as rs;
    sentry_ok(att, source, rs::SOURCE_CRATES_IO)?;
    request_ok(request)?;
    let c = source.try_borrow()?;
    let a = att.try_borrow()?;
    let s = sentry_view(&c)?;
    let template = rs::template_digest(&SolKeccak, rs::SOURCE_CRATES_IO, s.name(), krate, version).ok_or(no(refuse::EVIDENCE))?;
    let terms = rs::Terms {
        source: rs::SOURCE_CRATES_IO,
        server_ids: s.server_ids(),
        accept: View(&a).accept(),
        root: pqtlsn_sol_wire::deployment::ATTEST_ROOT,
        template,
        template_kept: rs::template_digest_at(&SolKeccak, rs::SOURCE_CRATES_IO, s.name(), krate, version, false).ok_or(no(refuse::EVIDENCE))?,
        krate,
        version,
    };
    let now = u64::try_from(Clock::get()?.unix_timestamp).unwrap_or(0);
    let r = request.try_borrow()?;
    let at = *request.address().as_array();
    let requester: [u8; 32] = r[account::request::REQUESTER..account::request::REQUESTER + 32].try_into().map_err(|_| no(refuse::EVIDENCE))?;
    let res = results_of(results)?;
    let which = rs::At { index: response, digests, results: as_results(results, res.as_deref()) };
    let x = rs::reading_of(&SolKeccak, &SolSha, &r, at, &terms, &which, now, None).map_err(|_| no(refuse::EVIDENCE))?;
    let counts_as = terms.accept.seat(&x.seat, x.appraisal.as_ref()).map_err(|_| no(refuse::EVIDENCE))?;
    Ok(crate::Evidence {
        request: at,
        seat: x.seat,
        counts_as,
        requester,
        date: x.date,
        slot: x.slot,
        listed: x.yanked,
        id: [0; rs::MAX_ADVISORY_ID],
        id_len: 0,
    })
}

/// `Sweep`: an OSV batch reading of entries `first .. first + n` records each one's answer.
fn sweep(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [caller, att, source, request] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !caller.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    attestation_ok(id, att)?;
    let mut c = crate::Cur(d);
    let (first, n) = (usize::from(c.u16().map_err(no)?), usize::from(c.u16().map_err(no)?));
    c.end().map_err(no)?;
    // Each entry's answer, read before the attestation is written: a bit per entry of the batch.
    let mut listed = [0u8; crate::layout::MAX_ENTRIES / 8];
    let date = batch(att, source, request, first, n, |b, r| {
        pqtlsn_registry_sentry::batch_hits(r, |i, _| {
            let i = i as usize;
            if let Some(byte) = listed.get_mut(i / 8) {
                *byte |= 1 << (i % 8);
            }
        })
        .map_err(|_| no(refuse::EVIDENCE))?;
        Ok(b.date)
    })?;
    crate::sweep(&mut att.try_borrow_mut()?, first, n, date, &|i| Ok(listed[i / 8] & (1 << (i % 8)) != 0)).map_err(no)?;
    Ok(())
}

fn flag(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, att, fl, source, request, results, escrow, mint, token, _system, requester_tokens @ ..] = a else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    attestation_ok(id, att)?;
    let mut c = crate::Cur(d);
    let index = c.u16().map_err(no)?;
    let kind = c.u8().map_err(no)?;
    let ev = match kind {
        crate::YANKED => {
            let (response, digests, rest) = pqtlsn_registry_sentry::at_of(c.0).ok_or(no(refuse::EVIDENCE))?;
            crate::Cur(rest).end().map_err(no)?;
            let (krate, version) = entry_names(att, usize::from(index))?;
            yank_evidence(att, source, request, results, (response, digests), krate.as_slice(), version.as_slice())?
        }
        crate::ADVISORY => {
            let (first, n) = (usize::from(c.u16().map_err(no)?), usize::from(c.u16().map_err(no)?));
            c.end().map_err(no)?;
            let i = usize::from(index).checked_sub(first).filter(|&i| i < n).ok_or(no(refuse::INDEX))?;
            batch(att, source, request, first, n, |b, r| {
                let hit = pqtlsn_registry_sentry::batch_hit(r, i).map_err(|_| no(refuse::EVIDENCE))?;
                let mut id = [0u8; pqtlsn_registry_sentry::MAX_ADVISORY_ID];
                let len = hit.map_or(0, <[u8]>::len);
                id.get_mut(..len).ok_or(no(refuse::EVIDENCE))?.copy_from_slice(hit.unwrap_or_default());
                Ok(crate::Evidence {
                    request: b.request,
                    seat: b.seat,
                    counts_as: b.counts_as,
                    requester: b.requester,
                    date: b.date,
                    slot: b.slot,
                    listed: hit.is_some(),
                    id,
                    id_len: len as u8,
                })
            })?
        }
        _ => return Err(no(refuse::KIND)),
    };
    // The flag account: ["flag", attestation, its created slot, index, kind], created by the first
    // flagger at the canonical bump (searched once, then stored): an existing flag is checked with
    // its own. The created slot makes it this attestation's as made (review F4).
    let ix = index.to_le_bytes();
    let k = [kind];
    let made = View(&att.try_borrow()?).u64(L::CREATED_SLOT).to_le_bytes();
    let seeds: [&[u8]; 5] = [L::FLAG_SEED, att.address().as_ref(), &made, &ix, &k];
    let exists = fl.owned_by(id);
    let (at, bump) = if exists {
        let bump = *fl.try_borrow()?.get(L::flag::BUMP).ok_or(no(refuse::ACCOUNT))?;
        let at =
            Address::create_program_address(&[seeds[0], seeds[1], seeds[2], seeds[3], seeds[4], &[bump]], id).map_err(|_| no(refuse::ACCOUNT))?;
        (at, bump)
    } else {
        Address::find_program_address(&seeds, id)
    };
    if fl.address() != &at {
        return Err(no(refuse::ACCOUNT));
    }
    if !exists {
        if fl.data_len() != 0 || !fl.owned_by(&pinocchio_system::ID) {
            return Err(no(refuse::ACCOUNT));
        }
        let b = [bump];
        let seeds = [
            Seed::from(L::FLAG_SEED),
            Seed::from(att.address().as_ref()),
            Seed::from(&made[..]),
            Seed::from(&ix[..]),
            Seed::from(&k[..]),
            Seed::from(&b[..]),
        ];
        let signer = [Signer::from(&seeds[..])];
        let len = L::flag::len(usize::from(att.try_borrow()?[L::QUORUM]));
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
