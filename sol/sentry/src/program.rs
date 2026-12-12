//! The entrypoint: account checks and the six instructions over the crate's pure rules.

use crate::layout::{artifact as A, sentry as S};
use crate::{refuse, History, Reading, Terms};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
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

/// Keccak-256 (`sol_keccak256`) over at most four parts.
struct Kec;

impl pqtlsn_wire::Keccak for Kec {
    fn hashv(&self, parts: &[&[u8]]) -> [u8; 32] {
        #[repr(C)]
        struct Slice {
            ptr: *const u8,
            len: u64,
        }
        assert!(parts.len() <= 4, "at most four parts");
        let mut s: [Slice; 4] = core::array::from_fn(|_| Slice { ptr: core::ptr::null(), len: 0 });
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
        5 => close_reading(id, a, d),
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
    if !s.owned_by(id) || s.data_len() != S::LEN || s.try_borrow()?[..8] != S::MAGIC {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(())
}

/// The artifact is this program's and belongs to `sentry`.
fn artifact_ok(id: &Address, sentry: &AccountView, art: &AccountView) -> ProgramResult {
    if !art.owned_by(id) || art.data_len() != A::LEN {
        return Err(no(refuse::ACCOUNT));
    }
    let d = art.try_borrow()?;
    if d[..8] != A::MAGIC || d[A::SENTRY..A::SENTRY + 32] != *sentry.address().as_array() {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(())
}

/// Write the keys, the accepted seats, measurements, floors and provers, and the age limit into
/// the sentry's bytes.
fn put_terms(c: &mut [u8], name: &[u8], cur: &mut Cursor<'_>) -> ProgramResult {
    let max_age = cur.u32()?;
    let n_keys = usize::from(cur.u8()?);
    if n_keys == 0 || n_keys > S::MAX_KEYS {
        return Err(no(refuse::TERMS));
    }
    let keys = cur.take(32 * n_keys)?;
    let (accept, rest) = Accept::parse(cur.0).ok_or(no(refuse::TERMS))?;
    Cursor(rest).end()?;
    c[S::MAX_AGE..S::MAX_AGE + 4].copy_from_slice(&max_age.to_le_bytes());
    c[S::N_KEYS] = n_keys as u8;
    c[S::N_SEATS] = (accept.seats.len() / 32) as u8;
    c[S::N_MEASUREMENTS] = (accept.measurements.len() / 32) as u8;
    c[S::N_PROVERS] = (accept.provers.len() / 32) as u8;
    c[S::MAX_STATUS..S::MAX_STATUS + pqtlsn_sol_wire::accept::Floors::LEN].copy_from_slice(&accept.floors.to_bytes());
    c[S::SERVER_IDS..S::NAME].fill(0);
    for (k, spki) in keys.chunks_exact(32).enumerate() {
        let spki: &[u8; 32] = spki.try_into().map_err(|_| no(refuse::TERMS))?;
        let sid = pqtlsn_wire::digest::server_id(&Kec, name, spki).ok_or(no(refuse::TERMS))?;
        c[S::SERVER_IDS + 32 * k..S::SERVER_IDS + 32 * (k + 1)].copy_from_slice(&sid);
        c[S::SPKIS + 32 * k..S::SPKIS + 32 * (k + 1)].copy_from_slice(spki);
    }
    c[S::SEATS..S::SEATS + accept.seats.len()].copy_from_slice(accept.seats);
    c[S::MEASUREMENTS..S::MEASUREMENTS + accept.measurements.len()].copy_from_slice(accept.measurements);
    c[S::PROVERS..S::PROVERS + accept.provers.len()].copy_from_slice(accept.provers);
    Ok(())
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
    let bump = create_pda(id, creator, sentry, &[S::SEED, creator.address().as_ref()], S::LEN)?;
    let mut c = sentry.try_borrow_mut()?;
    c[..8].copy_from_slice(&S::MAGIC);
    c[S::ADMIN..S::ADMIN + 32].copy_from_slice(creator.address().as_ref());
    c[S::SOURCE] = source;
    c[S::BUMP] = bump;
    c[S::NAME_LEN] = name.len() as u8;
    c[S::NAME..S::NAME + name.len()].copy_from_slice(name);
    put_terms(&mut c, name, &mut cur)
}

fn set_terms(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [admin, sentry] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    sentry_ok(id, sentry)?;
    let mut c = sentry.try_borrow_mut()?;
    if !admin.is_signer() || c[S::ADMIN..S::ADMIN + 32] != *admin.address().as_array() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let mut name = [0u8; S::MAX_NAME];
    let n = usize::from(c[S::NAME_LEN]);
    name[..n].copy_from_slice(&c[S::NAME..S::NAME + n]);
    put_terms(&mut c, &name[..n], &mut Cursor(d))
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
    let template = {
        let c = sentry.try_borrow()?;
        // An artifact's history is of crates.io readings; an OSV sentry only holds keys and seats.
        if c[S::SOURCE] != crate::SOURCE_CRATES_IO {
            return Err(no(refuse::TERMS));
        }
        let n = usize::from(c[S::NAME_LEN]);
        crate::template_digest(&Kec, c[S::SOURCE], &c[S::NAME..S::NAME + n], krate, version).ok_or(no(refuse::TERMS))?
    };
    let key = crate::artifact_key(&Kec, krate, version);
    let bump = create_pda(id, payer, art, &[A::SEED, sentry.address().as_ref(), &key], A::LEN)?;
    let mut o = art.try_borrow_mut()?;
    o[..8].copy_from_slice(&A::MAGIC);
    o[A::SENTRY..A::SENTRY + 32].copy_from_slice(sentry.address().as_ref());
    o[A::TEMPLATE..A::TEMPLATE + 32].copy_from_slice(&template);
    o[A::BUMP] = bump;
    o[A::CRATE_LEN] = krate.len() as u8;
    o[A::VERSION_LEN] = version.len() as u8;
    o[A::CRATE..A::CRATE + krate.len()].copy_from_slice(krate);
    o[A::VERSION..A::VERSION + version.len()].copy_from_slice(version);
    Ok(())
}

/// The base program's attestation account of the seat of the request `r` (its bytes, or `None` if
/// it does not exist): `record` must be at `["attest", seat]` of the base program, existing or not,
/// so that no caller can leave a seat's record out of what is kept of its reading.
fn seat_record<'a>(r: &[u8], record: &'a AccountView) -> Result<Option<pinocchio::account::Ref<'a, [u8]>>, ProgramError> {
    let seat = r.get(account::request::SEAT..account::request::SEAT + 32).ok_or(no(refuse::NOT_REQUEST))?;
    let (at, _) = Address::find_program_address(&[pqtlsn_sol_wire::attest::ATTEST_SEED, seat], &BASE);
    if record.address() != &at {
        return Err(no(refuse::ACCOUNT));
    }
    Ok(if record.owned_by(&BASE) { Some(record.try_borrow()?) } else { None })
}

/// The reading `request` is of the artifact's (crate, version) under the sentry's terms, its seat's
/// attestation read from `record`; with `fresh`, within the sentry's age limit.
fn reading(
    sentry: &AccountView,
    art: &AccountView,
    request: &AccountView,
    record: &AccountView,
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
    let rec = seat_record(&r, record)?;
    let o = art.try_borrow()?;
    let mut ids = [[0u8; 32]; S::MAX_KEYS];
    let nk = usize::from(c[S::N_KEYS]).min(S::MAX_KEYS);
    for (k, id) in ids.iter_mut().enumerate().take(nk) {
        id.copy_from_slice(&c[S::SERVER_IDS + 32 * k..S::SERVER_IDS + 32 * (k + 1)]);
    }
    let terms = Terms {
        source: c[S::SOURCE],
        server_ids: &ids[..nk],
        accept: crate::accept_of(&c).ok_or(no(refuse::ACCOUNT))?,
        root: pqtlsn_sol_wire::deployment::ATTEST_ROOT,
        template: o[A::TEMPLATE..A::TEMPLATE + 32].try_into().map_err(|_| no(refuse::ACCOUNT))?,
        krate: &o[A::CRATE..A::CRATE + usize::from(o[A::CRATE_LEN])],
        version: &o[A::VERSION..A::VERSION + usize::from(o[A::VERSION_LEN])],
    };
    let max_age = fresh.then(|| u64::from(u32::from_le_bytes(c[S::MAX_AGE..S::MAX_AGE + 4].try_into().unwrap_or([0; 4]))));
    crate::reading_of(&r, *request.address().as_array(), &terms, rec.as_deref(), now, max_age).map_err(no)
}

fn record(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let (caller, sentry, art, request, record, seat_accounts) = match a {
        [caller, sentry, art, request, record] => (caller, sentry, art, request, record, None),
        [caller, sentry, art, request, record, payer, seat_reading, _system] => (caller, sentry, art, request, record, Some((payer, seat_reading))),
        _ => return Err(ProgramError::NotEnoughAccountKeys),
    };
    if !caller.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    sentry_ok(id, sentry)?;
    artifact_ok(id, sentry, art)?;
    Cursor(d).end()?;
    let clock = Clock::get()?;
    let now = u64::try_from(clock.unix_timestamp).unwrap_or(0);
    let r = reading(sentry, art, request, record, now, true)?;
    let mut o = art.try_borrow_mut()?;
    let mut h = History::read(&o).ok_or(no(refuse::ACCOUNT))?;
    let alarm = h.take(&r);
    h.write(&mut o).ok_or(no(refuse::ACCOUNT))?;
    if let Some(kind) = alarm {
        crate::raise(&mut o, kind, &h.first, &r, clock.slot, caller.address().as_array()).ok_or(no(refuse::ACCOUNT))?;
    }
    drop(o);
    if let Some((payer, seat_reading)) = seat_accounts {
        keep_seat_reading(id, sentry, art, request, payer, seat_reading, &r, clock.slot)?;
    }
    Ok(())
}

/// Create the seat's reading `["reading", artifact, seat, prover]` from `r` (`prover` its
/// submitter) if that seat has none through that prover yet; an existing one (this program's, at
/// that address) is left as it is.
#[allow(clippy::too_many_arguments)]
fn keep_seat_reading(
    id: &Address,
    sentry: &AccountView,
    art: &AccountView,
    request: &AccountView,
    payer: &AccountView,
    seat_reading: &mut AccountView,
    r: &Reading,
    slot: u64,
) -> ProgramResult {
    use crate::layout::seat_reading as R;
    let seeds: [&[u8]; 4] = [R::SEED, art.address().as_ref(), &r.seat, &r.submitter];
    if seat_reading.owned_by(id) {
        let (addr, _) = Address::find_program_address(&seeds, id);
        if seat_reading.address() != &addr || seat_reading.data_len() != R::LEN {
            return Err(no(refuse::ACCOUNT));
        }
        return Ok(());
    }
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let requester: [u8; 32] = {
        use account::request as rq;
        request.try_borrow()?[rq::REQUESTER..rq::REQUESTER + 32].try_into().map_err(|_| no(refuse::NOT_REQUEST))?
    };
    let (key, bump) = {
        let o = art.try_borrow()?;
        let krate = &o[A::CRATE..A::CRATE + usize::from(o[A::CRATE_LEN])];
        let version = &o[A::VERSION..A::VERSION + usize::from(o[A::VERSION_LEN])];
        let key = crate::artifact_key(&Kec, krate, version);
        (key, create_pda(id, payer, seat_reading, &seeds, R::LEN)?)
    };
    let rec = crate::SeatReading {
        sentry: *sentry.address().as_array(),
        artifact: *art.address().as_array(),
        key,
        bump,
        slot,
        requester,
        payer: *payer.address().as_array(),
        reading: *r,
    };
    seat_reading.try_borrow_mut()?.copy_from_slice(&rec.to_bytes());
    Ok(())
}

fn contradict(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [caller, sentry, art, req_a, req_b, rec_a, rec_b] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !caller.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    sentry_ok(id, sentry)?;
    artifact_ok(id, sentry, art)?;
    Cursor(d).end()?;
    if req_a.address() == req_b.address() {
        return Err(no(refuse::NO_CONTRADICTION));
    }
    let clock = Clock::get()?;
    let now = u64::try_from(clock.unix_timestamp).unwrap_or(0);
    let ra = reading(sentry, art, req_a, rec_a, now, false)?;
    let rb = reading(sentry, art, req_b, rec_b, now, false)?;
    let kind = crate::conflict(&ra, &rb);
    if kind == 0 {
        return Err(no(refuse::NO_CONTRADICTION));
    }
    let mut o = art.try_borrow_mut()?;
    crate::raise(&mut o, kind, &ra, &rb, clock.slot, caller.address().as_array()).ok_or(no(refuse::ACCOUNT))
}

/// `CloseReading`: the payer of a seat's reading takes its rent back.
fn close_reading(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
    let [payer, seat_reading] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    Cursor(d).end()?;
    if !seat_reading.owned_by(id) {
        return Err(no(refuse::ACCOUNT));
    }
    let sr = crate::SeatReading::from_bytes(&seat_reading.try_borrow()?).ok_or(no(refuse::ACCOUNT))?;
    if sr.payer != *payer.address().as_array() {
        return Err(no(refuse::NOT_PAYER));
    }
    let lamports = seat_reading.lamports();
    payer.set_lamports(payer.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?);
    seat_reading.set_lamports(0);
    seat_reading.close()
}
