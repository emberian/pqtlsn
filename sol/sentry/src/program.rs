//! The entrypoint: account checks and the five instructions over the crate's pure rules.

use crate::layout::{artifact as A, sentry as S};
use crate::{refuse, History, Reading, Terms};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult, Resize,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
use pqtlsn_sol_wire::{accept::Accept, account};

#[cfg(not(feature = "no-entrypoint"))]
pinocchio::no_allocator!();
#[cfg(not(feature = "no-entrypoint"))]
pinocchio::program_entrypoint!(process, 8);

/// The sol-pqtlsn deployment whose requests are readings.
const BASE: Address = Address::new_from_array(pqtlsn_sol_wire::deployment::BASE_PROGRAM);

const fn no(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

/// Keccak-256 (`sol_keccak256`) over at most [`PARTS`] parts: a request list's digest is the
/// domain, the count and each request's digest (`pqtlsn_wire::digest::requests_digest`).
struct Kec;

const PARTS: usize = 2 + pqtlsn_wire::records::MAX_REQUESTS;

impl pqtlsn_wire::Keccak for Kec {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        #[repr(C)]
        struct Slice {
            ptr: *const u8,
            len: u64,
        }
        assert!(parts.len() <= PARTS, "at most PARTS parts");
        let mut s: [Slice; PARTS] = core::array::from_fn(|_| Slice { ptr: core::ptr::null(), len: 0 });
        for (d, p) in s.iter_mut().zip(parts) {
            *d = Slice { ptr: p.as_ptr(), len: p.len() as u64 };
        }
        let mut out = [0u8; 32];
        // SAFETY: `s[..parts.len()]` are valid slice descriptors for the call; `out` is 32 bytes.
        unsafe {
            pinocchio::syscalls::sol_keccak256(s.as_ptr().cast(), parts.len() as u64, out.as_mut_ptr());
        }
        out
    }
}

pub fn process(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let (&op, d) = d.split_first().ok_or(no(refuse::TERMS))?;
    match op {
        0 => init(id, a, d),
        1 => set_terms(id, a, d),
        2 => track(id, a, d),
        3 => record(id, a, d),
        4 => contradict(id, a, d),
        _ => Err(no(refuse::TERMS)),
    }
}

/// Instruction data, read front to back.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProgramError> {
        if self.0.len() < n {
            return Err(no(refuse::TERMS));
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, ProgramError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, ProgramError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| no(refuse::TERMS))?))
    }
    /// `len u8 || bytes`.
    fn short(&mut self) -> Result<&'a [u8], ProgramError> {
        let n = usize::from(self.u8()?);
        self.take(n)
    }
    fn end(&self) -> ProgramResult {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(no(refuse::TERMS))
        }
    }
}

/// Create `acc` at the PDA `seeds ++ [bump]` of this program with `len` bytes, `payer` paying;
/// lamports sent to the address beforehand do not block it.
fn create_pda(id: &Address, payer: &AccountView, acc: &AccountView, seeds: &[&[u8]], len: usize) -> Result<u8, ProgramError> {
    let (addr, bump) = Address::find_program_address(seeds, id);
    if acc.address() != &addr || !acc.owned_by(&pinocchio_system::ID) || acc.data_len() != 0 {
        return Err(ProgramError::InvalidSeeds);
    }
    let b = [bump];
    let mut s: [Seed; 5] = [Seed::from(&b[..]), Seed::from(&b[..]), Seed::from(&b[..]), Seed::from(&b[..]), Seed::from(&b[..])];
    if seeds.len() > 4 {
        return Err(ProgramError::InvalidSeeds);
    }
    for (d, x) in s.iter_mut().zip(seeds) {
        *d = Seed::from(*x);
    }
    s[seeds.len()] = Seed::from(&b[..]);
    let signer = [Signer::from(&s[..=seeds.len()])];
    if acc.lamports() > 0 {
        let need = Rent::get()?.try_minimum_balance(len)?;
        if acc.lamports() < need {
            Transfer { from: payer, to: acc, lamports: need - acc.lamports() }.invoke()?;
        }
        Allocate { account: acc, space: len as u64 }.invoke_signed(&signer)?;
        Assign { account: acc, owner: id }.invoke_signed(&signer)?;
    } else {
        CreateAccount::with_minimum_balance(payer, acc, len as u64, id, None)?.invoke_signed(&signer)?;
    }
    Ok(bump)
}

fn sentry_ok(id: &Address, s: &AccountView) -> ProgramResult {
    if !s.owned_by(id) || crate::SentryView::new(&s.try_borrow()?).is_none() {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(())
}

/// The artifact is this program's, belongs to `sentry`, and has the length its head says.
fn artifact_ok(id: &Address, sentry: &AccountView, art: &AccountView) -> ProgramResult {
    if !art.owned_by(id) || art.data_len() < A::NAMES {
        return Err(no(refuse::ACCOUNT));
    }
    let d = art.try_borrow()?;
    let names = crate::names_len(&d).ok_or(no(refuse::ACCOUNT))?;
    if d[..8] != A::MAGIC || d[A::SENTRY..A::SENTRY + 32] != *sentry.address().as_array() || A::Slots::of(&d).map(|s| s.len(names)) != Some(d.len()) {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(())
}

/// Grow `acc` (this program's) to `len` bytes if shorter, `payer` topping up its rent.
fn grow(payer: &AccountView, acc: &mut AccountView, len: usize) -> ProgramResult {
    if acc.data_len() >= len {
        return Ok(());
    }
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let need = Rent::get()?.try_minimum_balance(len)?;
    if acc.lamports() < need {
        Transfer { from: payer, to: acc, lamports: need - acc.lamports() }.invoke()?;
    }
    acc.resize(len)
}

/// The terms `Init` and `SetTerms` carry: the age limit, the pinned keys (32 bytes each) and the
/// accepted lists.
struct NewTerms<'a> {
    max_age: u32,
    keys: &'a [u8],
    accept: Accept<'a>,
}

impl<'a> NewTerms<'a> {
    fn parse(cur: &mut Cursor<'a>) -> Result<Self, ProgramError> {
        let max_age = cur.u32()?;
        let n_keys = usize::from(cur.u8()?);
        if n_keys == 0 || n_keys > S::MAX_KEYS {
            return Err(no(refuse::TERMS));
        }
        let keys = cur.take(32 * n_keys)?;
        let (accept, rest) = Accept::parse(cur.0).ok_or(no(refuse::TERMS))?;
        Cursor(rest).end()?;
        Ok(Self { max_age, keys, accept })
    }

    /// The sentry's bytes for these terms under a name of `name` bytes.
    fn len(&self, name: usize) -> usize {
        S::len(name, self.keys.len() / 32, self.accept.encoded_len())
    }

    /// Into the sentry's bytes `c` (already [`Self::len`] long, its name written): the age limit,
    /// each key's server id under `name` and the key, and the lists.
    fn write(&self, c: &mut [u8], name: &[u8]) -> ProgramResult {
        let nk = self.keys.len() / 32;
        c[S::MAX_AGE..S::MAX_AGE + 4].copy_from_slice(&self.max_age.to_le_bytes());
        c[S::N_KEYS] = nk as u8;
        let (ids, spkis) = (S::server_ids_at(name.len()), S::spkis_at(name.len(), nk));
        for (k, spki) in self.keys.chunks_exact(32).enumerate() {
            let spki: &[u8; 32] = spki.try_into().map_err(|_| no(refuse::TERMS))?;
            let sid = pqtlsn_wire::digest::server_id(&Kec, name, spki).ok_or(no(refuse::TERMS))?;
            c[ids + 32 * k..ids + 32 * (k + 1)].copy_from_slice(&sid);
            c[spkis + 32 * k..spkis + 32 * (k + 1)].copy_from_slice(spki);
        }
        self.accept.write(&mut c[S::accept_at(name.len(), nk)..]).ok_or(no(refuse::TERMS))?;
        Ok(())
    }
}

fn init(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [creator, sentry, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !creator.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let mut cur = Cursor(d);
    let source = cur.u8()?;
    let name = cur.short()?;
    if !matches!(source, crate::SOURCE_CRATES_IO | crate::SOURCE_OSV) || !crate::valid_host(name) {
        return Err(no(refuse::TERMS));
    }
    let terms = NewTerms::parse(&mut cur)?;
    let bump = create_pda(id, creator, sentry, &[S::SEED, creator.address().as_ref()], terms.len(name.len()))?;
    let mut c = sentry.try_borrow_mut()?;
    c[..8].copy_from_slice(&S::MAGIC);
    c[S::ADMIN..S::ADMIN + 32].copy_from_slice(creator.address().as_ref());
    c[S::SOURCE] = source;
    c[S::BUMP] = bump;
    c[S::NAME_LEN] = name.len() as u8;
    c[S::NAME..S::NAME + name.len()].copy_from_slice(name);
    terms.write(&mut c, name)
}

fn set_terms(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [admin, sentry, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    sentry_ok(id, sentry)?;
    let (name, n) = {
        let c = sentry.try_borrow()?;
        if !admin.is_signer() || c[S::ADMIN..S::ADMIN + 32] != *admin.address().as_array() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        let v = crate::SentryView::new(&c).ok_or(no(refuse::ACCOUNT))?;
        let mut name = [0u8; S::MAX_NAME];
        name[..v.name().len()].copy_from_slice(v.name());
        (name, v.name().len())
    };
    let terms = NewTerms::parse(&mut Cursor(d))?;
    let len = terms.len(n);
    if len > sentry.data_len() {
        grow(admin, sentry, len)?;
    } else if len < sentry.data_len() {
        // The rent of the bytes dropped goes back to the admin.
        sentry.resize(len)?;
        let extra = sentry.lamports().saturating_sub(Rent::get()?.try_minimum_balance(len)?);
        sentry.set_lamports(sentry.lamports() - extra);
        admin.set_lamports(admin.lamports().checked_add(extra).ok_or(ProgramError::ArithmeticOverflow)?);
    }
    terms.write(&mut sentry.try_borrow_mut()?, &name[..n])
}

fn track(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, sentry, art, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    sentry_ok(id, sentry)?;
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let mut cur = Cursor(d);
    let (krate, version) = (cur.short()?, cur.short()?);
    cur.end()?;
    {
        let c = sentry.try_borrow()?;
        let v = crate::SentryView::new(&c).ok_or(no(refuse::ACCOUNT))?;
        // An artifact's history is of crates.io readings; an OSV sentry only holds keys and seats.
        if v.source() != crate::SOURCE_CRATES_IO {
            return Err(no(refuse::TERMS));
        }
        crate::template_digest(&Kec, v.source(), v.name(), krate, version).ok_or(no(refuse::TERMS))?;
    }
    let key = crate::artifact_key(&Kec, krate, version);
    let bump = create_pda(id, payer, art, &[A::SEED, sentry.address().as_ref(), &key], A::len(krate.len() + version.len()))?;
    let mut o = art.try_borrow_mut()?;
    o[..8].copy_from_slice(&A::MAGIC);
    o[A::SENTRY..A::SENTRY + 32].copy_from_slice(sentry.address().as_ref());
    o[A::BUMP] = bump;
    o[A::CRATE_LEN] = krate.len() as u8;
    o[A::VERSION_LEN] = version.len() as u8;
    o[A::NAMES..A::NAMES + krate.len()].copy_from_slice(krate);
    o[A::NAMES + krate.len()..A::NAMES + krate.len() + version.len()].copy_from_slice(version);
    Ok(())
}

/// The reading response `index` of `request` is of the artifact's (crate, version) under the
/// sentry's terms, the request's list being the one of `digests` (its later responses read from
/// its results account `results`, an account of the base program at the address derived for the
/// request, `account::response`), its seat's appraisal
/// the one `Commit` copied into it; with `fresh`, within the sentry's age limit.
#[allow(clippy::too_many_arguments)]
fn reading(
    sentry: &AccountView,
    art: &AccountView,
    request: &AccountView,
    results: &AccountView,
    (index, digests): (usize, &[[u8; 32]]),
    now: u64,
    fresh: bool,
) -> Result<Reading, ProgramError> {
    let c = sentry.try_borrow()?;
    if !request.owned_by(&BASE) {
        return Err(no(refuse::NOT_REQUEST));
    }
    let r = request.try_borrow()?;
    // A request account lives at the PDA of its requester and nonce, with the bump it stores: no
    // other account the program owns (a buffer, a seat) is taken for one.
    {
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
    }
    let o = art.try_borrow()?;
    let v = crate::SentryView::new(&c).ok_or(no(refuse::ACCOUNT))?;
    let (krate, version) = crate::artifact_names(&o).ok_or(no(refuse::ACCOUNT))?;
    let terms = Terms {
        source: v.source(),
        server_ids: v.server_ids(),
        accept: v.accept(),
        root: pqtlsn_sol_wire::deployment::ATTEST_ROOT,
        template: crate::template_digest(&Kec, v.source(), v.name(), krate, version).ok_or(no(refuse::TERMS))?,
        template_kept: crate::template_digest_at(&Kec, v.source(), v.name(), krate, version, false).ok_or(no(refuse::TERMS))?,
        krate,
        version,
    };
    let max_age = fresh.then(|| u64::from(v.max_age()));
    let res = if results.owned_by(&BASE) { Some(results.try_borrow()?) } else { None };
    let results = account::Results { address: *results.address().as_array(), data: res.as_deref().unwrap_or(&[]) };
    let at = crate::At { index, digests, results };
    crate::reading_of(&Kec, &pqtlsn_sol_program::chain::SolSha, &r, *request.address().as_array(), &terms, &at, now, max_age).map_err(no)
}

fn record(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [caller, sentry, art, request, results, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !caller.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    sentry_ok(id, sentry)?;
    artifact_ok(id, sentry, art)?;
    let (index, digests, rest) = crate::at_of(d).ok_or(no(refuse::TERMS))?;
    Cursor(rest).end()?;
    let clock = Clock::get()?;
    let now = u64::try_from(clock.unix_timestamp).unwrap_or(0);
    let r = reading(sentry, art, request, results, (index, digests), now, true)?;
    let (h, alarm, need) = {
        let o = art.try_borrow()?;
        let mut h = History::read(&o).ok_or(no(refuse::ACCOUNT))?;
        let alarm = h.take(&r);
        let need = h.need(&o, alarm.is_some()).ok_or(no(refuse::ACCOUNT))?;
        (h, alarm, need)
    };
    grow(caller, art, need)?;
    let mut o = art.try_borrow_mut()?;
    h.write(&mut o).ok_or(no(refuse::ACCOUNT))?;
    if let Some(kind) = alarm {
        crate::raise(&mut o, kind, &h.first, &r, clock.slot, caller.address().as_array()).ok_or(no(refuse::ACCOUNT))?;
    }
    Ok(())
}

fn contradict(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [caller, sentry, art, req_a, req_b, res_a, res_b, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !caller.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    sentry_ok(id, sentry)?;
    artifact_ok(id, sentry, art)?;
    let (ia, da, rest) = crate::at_of(d).ok_or(no(refuse::TERMS))?;
    let (ib, db, rest) = crate::at_of(rest).ok_or(no(refuse::TERMS))?;
    Cursor(rest).end()?;
    if req_a.address() == req_b.address() {
        return Err(no(refuse::NO_CONTRADICTION));
    }
    let clock = Clock::get()?;
    let now = u64::try_from(clock.unix_timestamp).unwrap_or(0);
    let ra = reading(sentry, art, req_a, res_a, (ia, da), now, false)?;
    let rb = reading(sentry, art, req_b, res_b, (ib, db), now, false)?;
    let kind = crate::conflict(&ra, &rb);
    if kind == 0 {
        return Err(no(refuse::NO_CONTRADICTION));
    }
    let need = {
        let o = art.try_borrow()?;
        History::read(&o).and_then(|h| h.need(&o, true)).ok_or(no(refuse::ACCOUNT))?
    };
    grow(caller, art, need)?;
    let mut o = art.try_borrow_mut()?;
    crate::raise(&mut o, kind, &ra, &rb, clock.slot, caller.address().as_array()).ok_or(no(refuse::ACCOUNT))
}
