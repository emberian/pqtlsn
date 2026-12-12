//! An example consumer of sol-pqtlsn, meant to be copied. It reads the sol-pqtlsn program it was
//! built for ([`pqtlsn_sol_wire::deployment::BASE_PROGRAM`]). Its upgrade authority, once, pins
//! which server (its name and the key its certificate certifies), which request
//! template (its bytes), which query and which request terms it trusts, and who may ask. Asking is
//! by CPI with the consumer's PDA as the requester (so the request account's address is derivable
//! from the consumer and a nonce), every term from the consumer account, as a pool request any
//! prover may commit, served by one seat, authenticated-only (`Engines::default_for` a pool
//! request), under the response check `Init` pinned (`check`:
//! `account::request::CHECK_TAGS`, with `CHECK_CLOSE` for a server that ends its responses with
//! `close_notify`; 0 none); only the pinned admin may ask, since the fees come from the consumer's token
//! account. The answer is read straight from the request account with no CPI: owner, address,
//! state, server, template, the query itself, the request's policy (a joint request),
//! the seat, the requester, the value's type and freshness are checked, and a JSON number such as `0.0421` is stored as an
//! integer in millionths.
//!
//! Instructions (`tag u8` first):
//! * 0 `Init {max_age_s u32, admin (32), prover_fee u64,
//!   seat_fee u64, deadline_slots u64, check u8, suite u8 (the suite its requests declare,
//!   `account::request::SUITE`), max_response_records u16, max_response_bytes u32,
//!   seat (32), spki_sha256 (32), name_len u8, name, template_len u16, template, url_len u16, url,
//!   query}` `[authority s w, consumer w, system, program_data]`, `authority` the consumer
//!   program's upgrade authority (named by its ProgramData account). The response limits are the
//!   ones every request it asks declares, each from 1 to the largest the program takes
//!   (`account::request::LARGEST_RECORDS`, `MAX_BUFFER`): its fees are priced for them, so it
//!   never declares none (which the program would store as the largest);
//! * 1 `Ask {nonce u64, request_bump u8, escrow_bump u8}` `[admin s w, consumer, request w, escrow w, seat, consumer_token w,
//!   mint, token_program, system, sol_program, builder_token, template w]`: the admin pays the
//!   request's rent and its template buffer's (`template`, at `create_with_seed(consumer,
//!   template_seed(request), sol_program)`, which `Ask` makes and writes the pinned template into
//!   by CPI, the consumer's PDA signing as its maker), the consumer's token account the fees and
//!   the builders' share of each (`builder_token`, the builders' associated token account, which
//!   the sol-pqtlsn program checks); the request lists the one seat `seat`; the two bumps are
//!   the request's and its escrow's (`pqtlsn_sol_wire::ix::RequestBumps`), which the client
//!   derives and `CreateRequest` checks;
//! * 2 `Use {nonce u64}` `[consumer w, request]`;
//! * 3 `Close {}` `[admin s, consumer, request w, escrow w, consumer_token w, mint,
//!   token_program, payer w, sol_program, template w]`: once the request settled (and its answer
//!   was used, if it had one), the admin closes it by CPI with the consumer's PDA as the requester;
//!   what the escrow still holds goes to the consumer's token account, the rent of the request, its
//!   escrow and its template buffer to `payer`, the account that paid the request's when it was
//!   asked.
//! * 4 `InitAttested {`[`attested_policy::init_data`]`}` `[authority s w, policy w, system,
//!   program_data]`: the upgrade authority pins an attested-seat policy ([`attested::AttestWant`]:
//!   root, images and platforms, TCB date, status and evaluation number, refused advisories,
//!   machine pins, the end of classical attestation) at the PDA [`attested_policy::SEED`].
//!   With it, a consumer `Init`ed with an all-zero seat asks any seat its admin names, and
//! * 5 `UseAttested {nonce u64}` `[consumer w, request, policy]` takes the answer
//!   only if the seat that released it was attested under the policy when the answer was committed
//!   (`attested::check_attested`, over the appraisal `Commit` copied into the request: no record, no
//!   seat account, no clock), with every other check of `Use`. A seat is then chosen by what it
//!   runs, not by its key, and what becomes of the seat after its release does not change whether
//!   its answer is taken.
//! * 6 `SetAttested {`[`attested_policy::init_data`]`}` `[authority s, policy w, program_data]`:
//!   the upgrade authority replaces the policy `InitAttested` pinned, whole, in one transaction
//!   (an image added at a release, a platform at a firmware roll, one dropped on disclosure day:
//!   `pqtlsn-sol measurements follow` sends it from the published releases).
//! * 7 `CloseConsumer {}` `[admin s w, policy w, consumer w]`: the admin closes the consumer and
//!   its attested policy (`policy` at [`attested_policy::SEED`], closed if it exists), their rent
//!   to the admin. A request still open is then closed by the base program's `CloseRequest`
//!   (anyone, after its close grace; the rent to its payer); the consumer's DREGG account is the
//!   consumer PDA's and asks again after a new `Init`.
#![cfg_attr(target_os = "solana", no_std)]

/// The checks a consumer accepting any attested seat makes, as a function its `UseAttested` calls.
pub mod attested;

/// The attested-seat policy account (`InitAttested`): an [`attested::AttestWant`] with small
/// fixed maximum counts, so the account has one size.
pub mod attested_policy {
    use super::attested::AttestWant;

    pub const MAGIC: [u8; 8] = *b"PQSLCAP5";
    pub const ROOT: usize = 8; // 32
    pub const MIN_TCB_DATE: usize = 40; // i64
    pub const CLASSICAL_UNTIL: usize = 48; // i64
    pub const MIN_TCB_EVAL: usize = 56; // u32
    pub const UP_TO_DATE_ONLY: usize = 60; // u8
    /// How many of each list are set.
    pub const N_IMAGES: usize = 61; // u8
    pub const N_PLATFORMS: usize = 62; // u8
    pub const N_ADVISORIES: usize = 63; // u8
    pub const N_FMSPCS: usize = 64; // u8
    pub const N_PPID_HASHES: usize = 65; // u8
    pub const N_MROWNERS: usize = 66; // u8
    /// The bump of the policy's PDA, written by the program (zero in `InitAttested`'s data), then
    /// 4 bytes zero.
    pub const BUMP: usize = 67; // u8
    pub const IMAGES: usize = 72; // MAX_IMAGES × 32
    pub const PLATFORMS: usize = IMAGES + 32 * MAX_IMAGES; // MAX_PLATFORMS × 32
    pub const ADVISORIES: usize = PLATFORMS + 32 * MAX_PLATFORMS; // MAX_ADVISORIES × u16
    pub const FMSPCS: usize = ADVISORIES + 2 * MAX_ADVISORIES; // MAX_PINS × 6
    pub const PPID_HASHES: usize = FMSPCS + 6 * MAX_PINS; // MAX_PINS × 32
    pub const MROWNERS: usize = PPID_HASHES + 32 * MAX_PINS; // MAX_PINS × 48
    pub const LEN: usize = MROWNERS + 48 * MAX_PINS;
    /// Images and platforms, each: a release and the one before it during a roll, each on the
    /// current and the next firmware of two machine types, with room to spare.
    pub const MAX_IMAGES: usize = 4;
    pub const MAX_PLATFORMS: usize = 4;
    pub const MAX_ADVISORIES: usize = 8;
    /// The most FMSPCs, PPID hashes and `MROWNER`s a policy pins, each.
    pub const MAX_PINS: usize = 2;
    pub const SEED: &[u8] = b"attested-policy";

    /// The fixed part of `InitAttested`'s data: the account's bytes from [`ROOT`] to [`IMAGES`].
    /// The lists follow, each as long as its count says: images (32 each), platforms (32),
    /// advisories (u16 LE), FMSPCs (6), PPID hashes (32), `MROWNER`s (48).
    pub const INIT_FIXED: usize = IMAGES - ROOT;
    /// The longest `InitAttested` data.
    pub const INIT_MAX: usize = LEN - ROOT;

    /// `InitAttested`'s data after its tag for the policy `w`, written to `out`; its length.
    /// `None` if a list is longer than the account holds, or no image or no platform is listed.
    #[must_use]
    pub fn init_data(w: &AttestWant<'_>, out: &mut [u8; INIT_MAX]) -> Option<usize> {
        if w.images.is_empty()
            || w.platforms.is_empty()
            || w.images.len() > MAX_IMAGES
            || w.platforms.len() > MAX_PLATFORMS
            || w.refused_advisories.len() > MAX_ADVISORIES
            || w.fmspcs.len() > MAX_PINS
            || w.ppid_hashes.len() > MAX_PINS
            || w.mrowners.len() > MAX_PINS
        {
            return None;
        }
        out.fill(0);
        let at = |o: usize| o - ROOT;
        out[..32].copy_from_slice(&w.root);
        out[at(MIN_TCB_DATE)..at(MIN_TCB_DATE) + 8].copy_from_slice(&w.min_tcb_date.to_le_bytes());
        out[at(CLASSICAL_UNTIL)..at(CLASSICAL_UNTIL) + 8].copy_from_slice(&w.classical_until.to_le_bytes());
        out[at(MIN_TCB_EVAL)..at(MIN_TCB_EVAL) + 4].copy_from_slice(&w.min_tcb_eval.to_le_bytes());
        out[at(UP_TO_DATE_ONLY)] = u8::from(w.up_to_date_only);
        out[at(N_IMAGES)] = w.images.len() as u8;
        out[at(N_PLATFORMS)] = w.platforms.len() as u8;
        out[at(N_ADVISORIES)] = w.refused_advisories.len() as u8;
        out[at(N_FMSPCS)] = w.fmspcs.len() as u8;
        out[at(N_PPID_HASHES)] = w.ppid_hashes.len() as u8;
        out[at(N_MROWNERS)] = w.mrowners.len() as u8;
        let mut n = INIT_FIXED;
        let mut put = |b: &[u8]| {
            out[n..n + b.len()].copy_from_slice(b);
            n += b.len();
        };
        w.images.iter().for_each(|m| put(m));
        w.platforms.iter().for_each(|m| put(m));
        w.refused_advisories.iter().for_each(|a| put(&a.to_le_bytes()));
        w.fmspcs.iter().for_each(|f| put(f));
        w.ppid_hashes.iter().for_each(|h| put(h));
        w.mrowners.iter().for_each(|o| put(o));
        Some(n)
    }

    /// The policy account's bytes ([`LEN`]) for `InitAttested` data `d` ([`init_data`]). `None`
    /// unless `d` is exactly its fixed part and the lists its counts name, each within its
    /// maximum, with at least one image and one platform, a boolean that is 0 or 1 and zero
    /// padding.
    #[must_use]
    pub fn account(d: &[u8]) -> Option<[u8; LEN]> {
        let at = |o: usize| o - ROOT;
        let fixed = d.get(..INIT_FIXED)?;
        let n = |o: usize, max: usize| Some(usize::from(fixed[at(o)])).filter(|&n| n <= max);
        let (ni, npl, na) = (n(N_IMAGES, MAX_IMAGES)?, n(N_PLATFORMS, MAX_PLATFORMS)?, n(N_ADVISORIES, MAX_ADVISORIES)?);
        let (nf, np, no) = (n(N_FMSPCS, MAX_PINS)?, n(N_PPID_HASHES, MAX_PINS)?, n(N_MROWNERS, MAX_PINS)?);
        let mut padding = fixed[at(N_MROWNERS) + 1..].iter();
        if ni == 0 || npl == 0 || fixed[at(UP_TO_DATE_ONLY)] > 1 || padding.any(|&b| b != 0) {
            return None;
        }
        let lists = d.get(INIT_FIXED..)?;
        let parts = [(IMAGES, 32 * ni), (PLATFORMS, 32 * npl), (ADVISORIES, 2 * na), (FMSPCS, 6 * nf), (PPID_HASHES, 32 * np), (MROWNERS, 48 * no)];
        if lists.len() != parts.iter().map(|(_, len)| len).sum::<usize>() {
            return None;
        }
        let mut p = [0u8; LEN];
        p[..8].copy_from_slice(&MAGIC);
        p[ROOT..IMAGES].copy_from_slice(fixed);
        let mut from = 0;
        for (to, len) in parts {
            p[to..to + len].copy_from_slice(&lists[from..from + len]);
            from += len;
        }
        Some(p)
    }

    /// A policy account's lists, read out so an [`AttestWant`] can borrow them ([`Policy::want`]).
    #[derive(Clone, Debug)]
    pub struct Policy {
        root: [u8; 32],
        min_tcb_date: i64,
        classical_until: i64,
        min_tcb_eval: u32,
        up_to_date_only: bool,
        images: ([[u8; 32]; MAX_IMAGES], usize),
        platforms: ([[u8; 32]; MAX_PLATFORMS], usize),
        advisories: ([u16; MAX_ADVISORIES], usize),
        fmspcs: ([[u8; 6]; MAX_PINS], usize),
        ppid_hashes: ([[u8; 32]; MAX_PINS], usize),
        mrowners: ([[u8; 48]; MAX_PINS], usize),
    }

    impl Policy {
        /// The policy a policy account's data `p` holds; `None` unless it is one ([`MAGIC`],
        /// [`LEN`], counts within their maxima).
        #[must_use]
        pub fn read(p: &[u8]) -> Option<Self> {
            if p.len() != LEN || p[..8] != MAGIC {
                return None;
            }
            fn list<const N: usize, const MAX: usize>(p: &[u8], at: usize, n: u8) -> Option<([[u8; N]; MAX], usize)> {
                let n = Some(usize::from(n)).filter(|&n| n <= MAX)?;
                let mut out = [[0u8; N]; MAX];
                for (i, o) in out.iter_mut().enumerate().take(n) {
                    o.copy_from_slice(&p[at + N * i..at + N * (i + 1)]);
                }
                Some((out, n))
            }
            let i64_at = |o: usize| Some(i64::from_le_bytes(p[o..o + 8].try_into().ok()?));
            let u32_at = |o: usize| Some(u32::from_le_bytes(p[o..o + 4].try_into().ok()?));
            let (adv, na) = list::<2, MAX_ADVISORIES>(p, ADVISORIES, p[N_ADVISORIES])?;
            Some(Self {
                root: p[ROOT..ROOT + 32].try_into().ok()?,
                min_tcb_date: i64_at(MIN_TCB_DATE)?,
                classical_until: i64_at(CLASSICAL_UNTIL)?,
                min_tcb_eval: u32_at(MIN_TCB_EVAL)?,
                up_to_date_only: p[UP_TO_DATE_ONLY] != 0,
                images: list(p, IMAGES, p[N_IMAGES])?,
                platforms: list(p, PLATFORMS, p[N_PLATFORMS])?,
                advisories: (adv.map(u16::from_le_bytes), na),
                fmspcs: list(p, FMSPCS, p[N_FMSPCS])?,
                ppid_hashes: list(p, PPID_HASHES, p[N_PPID_HASHES])?,
                mrowners: list(p, MROWNERS, p[N_MROWNERS])?,
            })
        }

        /// What [`super::attested::check_attested`] takes.
        #[must_use]
        pub fn want(&self) -> AttestWant<'_> {
            AttestWant {
                root: self.root,
                images: &self.images.0[..self.images.1],
                platforms: &self.platforms.0[..self.platforms.1],
                min_tcb_date: self.min_tcb_date,
                up_to_date_only: self.up_to_date_only,
                min_tcb_eval: self.min_tcb_eval,
                refused_advisories: &self.advisories.0[..self.advisories.1],
                fmspcs: &self.fmspcs.0[..self.fmspcs.1],
                ppid_hashes: &self.ppid_hashes.0[..self.ppid_hashes.1],
                mrowners: &self.mrowners.0[..self.mrowners.1],
                classical_until: self.classical_until,
            }
        }
    }
}

/// The engines every request this consumer asks allows: what the clients write for a pool request.
pub const ENGINES: u8 = pqtlsn_sol_wire::policy::Engines::default_for(pqtlsn_sol_wire::policy::Mode::Pool) as u8;

/// Bytes of the `CreateRequest` `Ask` sends for the largest terms `Init` accepts.
pub const ASK_DATA_LEN: usize = pqtlsn_sol_wire::ix::CREATE_REQUEST_FIXED_LEN + layout::MAX_NAME + layout::MAX_URL + layout::QUERY_LEN;
/// Bytes of the `Write` `Ask` sends of the longest template `Init` accepts.
pub const WRITE_DATA_LEN: usize = 5 + layout::MAX_TEMPLATE;

/// Consumer account layout.
pub mod layout {
    pub const MAGIC: [u8; 8] = *b"PQSLCONA";
    /// `pqtlsn_wire::digest::server_id` of [`NAME`] and [`SPKI`], computed at `Init`.
    pub const SERVER_ID: usize = 8;
    /// `pqtlsn_wire::digest::template_digest` of the template's bytes, computed at `Init`.
    pub const TEMPLATE: usize = 40;
    pub const MAX_AGE: usize = 72; // u32
    pub const BUMP: usize = 76; // u8
    pub const NAME_LEN: usize = 77; // u8
    pub const URL_LEN: usize = 78; // u16
    pub const ADMIN: usize = 80; // 32
    pub const PROVER_FEE: usize = 112; // u64
    pub const SEAT_FEE: usize = 120; // u64
    pub const DEADLINE_SLOTS: usize = 128; // u64
    pub const PRICE_MICRO: usize = 136; // u64
    pub const PRICE_DATE: usize = 144; // u64, the server's Date
    pub const PRICE_SLOT: usize = 152; // u64
    /// The seat this consumer trusts. Its address is the digest of its owner, genesis, first key
    /// and first expiry (`pqtlsn_sol_wire::account::seat::digest`), and the first key's record
    /// outlives the seat: this address never names another seat.
    pub const SEAT: usize = 160; // 32
    pub const SPKI: usize = 192; // 32
    pub const TEMPLATE_LEN: usize = 224; // u16
    /// The response check every request it asks demands (`account::request::CHECK`).
    pub const CHECK: usize = 226; // u8
    /// The suite every request it asks declares (`account::request::SUITE`): its server's.
    pub const SUITE: usize = 227; // u8
    /// The response limits every request it asks declares (`account::request::MAX_RESPONSE_RECORDS`,
    /// `MAX_RESPONSE_BYTES`), never 0.
    pub const MAX_RESPONSE_RECORDS: usize = 228; // u16
    pub const MAX_RESPONSE_BYTES: usize = 230; // u32
    pub const NAME: usize = 234; // up to MAX_NAME
    pub const MAX_NAME: usize = pqtlsn_sol_wire::account::request::MAX_SERVER_NAME;
    pub const QUERY: usize = (NAME + MAX_NAME + 7) & !7; // QUERY_LEN
    pub const QUERY_LEN: usize = core::mem::size_of::<pqtlsn_sol_extract::Query>();
    pub const URL: usize = QUERY + QUERY_LEN; // up to MAX_URL
    pub const MAX_URL: usize = pqtlsn_sol_wire::account::request::MAX_URL;
    pub const TEMPLATE_BYTES: usize = URL + MAX_URL; // up to MAX_TEMPLATE
    /// The longest template this example keeps (the program takes up to
    /// `pqtlsn_sol_wire::account::request::MAX_TEMPLATE`).
    pub const MAX_TEMPLATE: usize = 1024;
    pub const LEN: usize = TEMPLATE_BYTES + MAX_TEMPLATE;
    pub const SEED: &[u8] = b"consumer";
}

/// `"0.0421"` as millionths; `None` for anything but `digits[.digits]` with at most 6 decimals.
#[must_use]
pub fn parse_micro(v: &[u8]) -> Option<u64> {
    let (int, frac) = match v.iter().position(|&b| b == b'.') {
        Some(p) => (&v[..p], &v[p + 1..]),
        None => (v, &[][..]),
    };
    if int.is_empty() || frac.len() > 6 || (v.contains(&b'.') && frac.is_empty()) {
        return None;
    }
    let mut x: u64 = 0;
    for &b in int.iter().chain(frac) {
        if !b.is_ascii_digit() {
            return None;
        }
        x = x.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    for _ in frac.len()..6 {
        x = x.checked_mul(10)?;
    }
    Some(x)
}

#[cfg(target_os = "solana")]
mod program {
    use super::layout as L;
    use pinocchio::{
        cpi::{invoke_signed, Seed, Signer},
        error::ProgramError,
        instruction::{InstructionAccount, InstructionView},
        sysvars::{clock::Clock, rent::Rent, Sysvar},
        AccountView, Address, ProgramResult,
    };
    use pinocchio_system::instructions::{Allocate, AllocateWithSeed, Assign, CreateAccount, Transfer};
    use pqtlsn_sol_wire::{account, ix};

    /// The sol-pqtlsn deployment this consumer asks and reads.
    const BASE: Address = Address::new_from_array(pqtlsn_sol_wire::deployment::BASE_PROGRAM);

    #[cfg(not(feature = "no-entrypoint"))]
    pinocchio::nostd_panic_handler!();
    #[cfg(not(feature = "no-entrypoint"))]
    pinocchio::no_allocator!();
    #[cfg(not(feature = "no-entrypoint"))]
    pinocchio::program_entrypoint!(process, 12);

    const BAD: ProgramError = ProgramError::InvalidInstructionData;
    const STATE: ProgramError = ProgramError::InvalidAccountData;

    /// `BPFLoaderUpgradeab1e11111111111111111111111`.
    const UPGRADEABLE_LOADER: Address = Address::new_from_array([
        2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22, 193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
    ]);

    fn arr<const N: usize>(d: &[u8], at: usize) -> Result<[u8; N], ProgramError> {
        d.get(at..at + N).and_then(|s| s.try_into().ok()).ok_or(BAD)
    }

    pub fn process(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let (&op, d) = d.split_first().ok_or(BAD)?;
        match op {
            0 => init(id, a, d),
            1 => ask(id, a, d),
            2 => use_answer(id, a, d),
            3 => close(id, a, d),
            4 => init_attested(id, a, d),
            5 => use_attested(id, a, d),
            6 => set_attested(id, a, d),
            7 => close_consumer(id, a, d),
            _ => Err(BAD),
        }
    }

    /// Makes `target`, an empty system account at the PDA `pda` signs for, this program's account
    /// of `len` bytes, `payer` paying its rent. Anyone may send lamports to an address before it
    /// exists, and `CreateAccount` refuses an address holding any: such an account is topped up,
    /// then allocated and assigned.
    fn create(id: &Address, payer: &AccountView, target: &AccountView, len: usize, pda: &[Signer]) -> ProgramResult {
        if target.lamports() > 0 {
            let need = Rent::get()?.try_minimum_balance(len)?;
            if target.lamports() < need {
                Transfer { from: payer, to: target, lamports: need - target.lamports() }.invoke()?;
            }
            Allocate { account: target, space: len as u64 }.invoke_signed(pda)?;
            Assign { account: target, owner: id }.invoke_signed(pda)
        } else {
            CreateAccount::with_minimum_balance(payer, target, len as u64, id, None)?.invoke_signed(pda)
        }
    }

    fn consumer_ok(id: &Address, c: &AccountView) -> ProgramResult {
        if !c.owned_by(id) || c.data_len() != L::LEN || c.try_borrow()?[..8] != L::MAGIC {
            return Err(STATE);
        }
        Ok(())
    }

    /// `authority` signs and is this program's upgrade authority, as its ProgramData account
    /// (derived from the program id, owned by the loader) names it.
    fn check_upgrade_authority(id: &Address, authority: &AccountView, program_data: &AccountView) -> ProgramResult {
        if !authority.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        let (addr, _) = Address::find_program_address(&[id.as_ref()], &UPGRADEABLE_LOADER);
        if program_data.address() != &addr || !program_data.owned_by(&UPGRADEABLE_LOADER) {
            return Err(STATE);
        }
        let d = program_data.try_borrow()?;
        if d.get(..4) != Some(&3u32.to_le_bytes()[..]) || d.get(12) != Some(&1) || d.get(13..45) != Some(authority.address().as_ref()) {
            return Err(ProgramError::MissingRequiredSignature);
        }
        Ok(())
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

    fn init(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [authority, consumer, _system, program_data] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        check_upgrade_authority(id, authority, program_data)?;
        let mut at = 0usize;
        let mut take = |n: usize| -> Result<&[u8], ProgramError> {
            let s = d.get(at..at + n).ok_or(BAD)?;
            at += n;
            Ok(s)
        };
        // max_age, admin, the three amounts and slot counts, the check, the suite, the response
        // limits, seat, spki.
        let fixed = take(4 + 32 + 3 * 8 + 1 + 1 + 6 + 32 + 32)?;
        let name_len = usize::from(take(1)?[0]);
        let name = take(name_len)?;
        let tpl_len = usize::from(u16::from_le_bytes(take(2)?.try_into().map_err(|_| BAD)?));
        let tpl = take(tpl_len)?;
        let url_len = usize::from(u16::from_le_bytes(take(2)?.try_into().map_err(|_| BAD)?));
        let url = take(url_len)?;
        let query = take(L::QUERY_LEN)?;
        if at != d.len() || name.is_empty() || name_len > L::MAX_NAME || tpl.is_empty() || tpl_len > L::MAX_TEMPLATE || url_len > L::MAX_URL {
            return Err(BAD);
        }
        // A check the table of combinations takes for this consumer's policy, or the program would
        // refuse every request it asks.
        let (check, suite) = (fixed[60], fixed[61]);
        let policy = pqtlsn_sol_wire::policy::Request::of(
            account::request::MODE_POOL,
            check,
            account::request::PAY_ON_MATCH,
            super::ENGINES,
            account::request::ANSWER_PUBLIC,
            suite,
        );
        if !policy.is_some_and(|p| pqtlsn_sol_wire::policy::request(&p).is_ok()) {
            return Err(BAD);
        }
        // Limits the program takes, each declared: never 0, which it would store as the largest.
        let records = u16::from_le_bytes(arr(fixed, 62)?);
        let bytes = u32::from_le_bytes(arr(fixed, 64)?);
        if !(1..=account::request::LARGEST_RECORDS).contains(&records) || !(1..=account::request::MAX_BUFFER).contains(&bytes) {
            return Err(BAD);
        }
        let spki: [u8; 32] = arr(fixed, 4 + 32 + 24 + 1 + 1 + 6 + 32)?;
        let server_id = pqtlsn_wire::digest::server_id(&Kec, name, &spki).ok_or(BAD)?;
        let template = pqtlsn_wire::digest::template_digest(&Kec, tpl);
        let (addr, bump) = Address::find_program_address(&[L::SEED], id);
        if consumer.address() != &addr || !consumer.owned_by(&pinocchio_system::ID) || consumer.data_len() != 0 {
            return Err(ProgramError::InvalidSeeds);
        }
        let b = [bump];
        let seeds = [Seed::from(L::SEED), Seed::from(&b)];
        create(id, authority, consumer, L::LEN, &[Signer::from(&seeds)])?;
        let mut c = consumer.try_borrow_mut()?;
        c[..8].copy_from_slice(&L::MAGIC);
        c[L::MAX_AGE..L::MAX_AGE + 4].copy_from_slice(&fixed[..4]);
        c[L::ADMIN..L::ADMIN + 32].copy_from_slice(&fixed[4..36]);
        c[L::PROVER_FEE..L::PROVER_FEE + 24].copy_from_slice(&fixed[36..60]);
        c[L::CHECK] = check;
        c[L::SUITE] = suite;
        c[L::MAX_RESPONSE_RECORDS..L::MAX_RESPONSE_RECORDS + 6].copy_from_slice(&fixed[62..68]);
        c[L::SEAT..L::SEAT + 32].copy_from_slice(&fixed[68..100]);
        c[L::SPKI..L::SPKI + 32].copy_from_slice(&spki);
        c[L::BUMP] = bump;
        c[L::SERVER_ID..L::SERVER_ID + 32].copy_from_slice(&server_id);
        c[L::TEMPLATE..L::TEMPLATE + 32].copy_from_slice(&template);
        c[L::NAME_LEN] = name_len as u8;
        c[L::NAME..L::NAME + name_len].copy_from_slice(name);
        c[L::TEMPLATE_LEN..L::TEMPLATE_LEN + 2].copy_from_slice(&(tpl_len as u16).to_le_bytes());
        c[L::TEMPLATE_BYTES..L::TEMPLATE_BYTES + tpl_len].copy_from_slice(tpl);
        c[L::URL_LEN..L::URL_LEN + 2].copy_from_slice(&(url_len as u16).to_le_bytes());
        c[L::URL..L::URL + url_len].copy_from_slice(url);
        c[L::QUERY..L::QUERY + L::QUERY_LEN].copy_from_slice(query);
        Ok(())
    }

    /// The admin asks; every term of the request is the consumer's. The pinned template goes first
    /// into the request's template buffer, the consumer's PDA its maker: made (its rent the
    /// admin's) and written by CPI here, then taken by `CreateRequest`.
    fn ask(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [admin, consumer, request, escrow, seat, token_acc, mint, token, system, sol, builder, template] = a else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        consumer_ok(id, consumer)?;
        let nonce: [u8; 8] = arr(d, 0)?;
        let [request_bump, escrow_bump] = arr(d, 8)?;
        if d.len() != 10 {
            return Err(BAD);
        }
        let bumps = ix::RequestBumps { request: request_bump, escrow: escrow_bump };
        let mut data = [0u8; super::ASK_DATA_LEN];
        let (bump, n) = {
            let c = consumer.try_borrow()?;
            if !admin.is_signer() || c[L::ADMIN..L::ADMIN + 32] != *admin.address().as_array() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if sol.address() != &BASE {
                return Err(ProgramError::IncorrectProgramId);
            }
            // An all-zero pinned seat: any seat the admin names, whose answer only `UseAttested`
            // takes (`Use` compares the answer's seat with the pinned one, which no seat is).
            let pinned = arr::<32>(&c, L::SEAT)?;
            if pinned != [0; 32] && seat.address().as_array() != &pinned {
                return Err(STATE);
            }
            let u64_at = |at: usize| arr::<8>(&c, at).map(u64::from_le_bytes);
            let name_len = usize::from(c[L::NAME_LEN]);
            let url_len = usize::from(u16::from_le_bytes(arr(&c, L::URL_LEN)?));
            let req = ix::CreateRequest {
                nonce: u64::from_le_bytes(nonce),
                prover_fee: u64_at(L::PROVER_FEE)?,
                seat_fee: u64_at(L::SEAT_FEE)?,
                deadline_slot: Clock::get()?.slot.saturating_add(u64_at(L::DEADLINE_SLOTS)?),
                mode: account::request::MODE_POOL,
                // The consumer records only a matched value: an unmatched answer is worth nothing
                // to it, so it pays the prover only for a match (the seat is paid for its release
                // either way).
                prover_pay: pqtlsn_sol_wire::account::request::PAY_ON_MATCH,
                check: c[L::CHECK],
                engines: super::ENGINES,
                // A public answer, which the consumer reads.
                answer: pqtlsn_sol_wire::account::request::ANSWER_PUBLIC,
                suite: c[L::SUITE],
                recipient: [0; 32],
                // One request, of the response limits `Init` pinned, which its fees price.
                n_requests: 1,
                max_response_records: u16::from_le_bytes(arr(&c, L::MAX_RESPONSE_RECORDS)?),
                max_response_bytes: u32::from_le_bytes(arr(&c, L::MAX_RESPONSE_BYTES)?),
                provers: &[],
                spki_sha256: arr(&c, L::SPKI)?,
                server_name: &c[L::NAME..L::NAME + name_len],
                template: arr(&c, L::TEMPLATE)?,
                url: &c[L::URL..L::URL + url_len],
                query: &c[L::QUERY..L::QUERY + L::QUERY_LEN],
            };
            (c[L::BUMP], req.encode(bumps, &mut data).ok_or(BAD)?)
        };
        let b = [bump];
        let seeds = [Seed::from(L::SEED), Seed::from(&b)];
        upload_template(admin, consumer, request, template, sol, &seeds)?;
        // `CreateRequest`'s accounts: the template buffer, then the request's one seat.
        let metas = [
            InstructionAccount::writable_signer(admin.address()),
            InstructionAccount::readonly_signer(consumer.address()),
            InstructionAccount::writable(request.address()),
            InstructionAccount::writable(escrow.address()),
            InstructionAccount::writable(token_acc.address()),
            InstructionAccount::readonly(mint.address()),
            InstructionAccount::readonly(token.address()),
            InstructionAccount::readonly(system.address()),
            InstructionAccount::readonly(builder.address()),
            InstructionAccount::writable(template.address()),
            InstructionAccount::readonly(seat.address()),
        ];
        let view = InstructionView { program_id: sol.address(), data: &data[..n], accounts: &metas };
        invoke_signed(
            &view,
            &[&*admin, &*consumer, &*request, &*escrow, &*token_acc, &*mint, &*token, &*system, &*builder, &*template, &*seat],
            &[Signer::from(&seeds)],
        )
    }

    /// The request's template buffer, made at `create_with_seed(consumer, template_seed(request),
    /// sol)` (`admin` paying its rent: a transfer, then `AllocateWithSeed`, so lamports someone sent
    /// the address first do not block it) and the consumer's pinned template written into it by
    /// the sol-pqtlsn program's `Write`, the consumer's PDA signing as its maker both times.
    #[inline(never)]
    fn upload_template(
        admin: &AccountView,
        consumer: &AccountView,
        request: &AccountView,
        template: &AccountView,
        sol: &AccountView,
        seeds: &[Seed],
    ) -> ProgramResult {
        let mut data = [0u8; super::WRITE_DATA_LEN];
        let n = {
            let c = consumer.try_borrow()?;
            let tpl_len = usize::from(u16::from_le_bytes(arr(&c, L::TEMPLATE_LEN)?));
            ix::write(&mut data, 0, &c[L::TEMPLATE_BYTES..L::TEMPLATE_BYTES + tpl_len]).ok_or(BAD)?
        };
        let len = account::request::BUFFER_HEAD + (n - 5);
        let need = Rent::get()?.try_minimum_balance(len)?;
        if template.lamports() < need {
            Transfer { from: admin, to: template, lamports: need - template.lamports() }.invoke()?;
        }
        let seed = account::request::template_seed(request.address().as_array());
        let seed = core::str::from_utf8(&seed).map_err(|_| BAD)?;
        let signer = [Signer::from(seeds)];
        AllocateWithSeed { account: template, base: consumer, seed, space: len as u64, owner: sol.address() }.invoke_signed(&signer)?;
        let metas = [
            InstructionAccount::readonly_signer(consumer.address()),
            InstructionAccount::readonly(request.address()),
            InstructionAccount::writable(template.address()),
        ];
        let view = InstructionView { program_id: sol.address(), data: &data[..n], accounts: &metas };
        invoke_signed(&view, &[consumer, request, template], &signer)
    }

    /// The admin closes a settled request of this consumer: the sol-pqtlsn program checks that it
    /// settled, that `payer` is the account that paid its rent, and that the token account is the
    /// consumer's.
    fn close(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [admin, consumer, request, escrow, token_acc, mint, token, payer, sol, template] = a else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        consumer_ok(id, consumer)?;
        if !d.is_empty() {
            return Err(BAD);
        }
        let bump = {
            let c = consumer.try_borrow()?;
            if !admin.is_signer() || c[L::ADMIN..L::ADMIN + 32] != *admin.address().as_array() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if sol.address() != &BASE {
                return Err(ProgramError::IncorrectProgramId);
            }
            c[L::BUMP]
        };
        let metas = [
            InstructionAccount::readonly_signer(consumer.address()),
            InstructionAccount::writable(request.address()),
            InstructionAccount::writable(escrow.address()),
            InstructionAccount::writable(token_acc.address()),
            InstructionAccount::readonly(mint.address()),
            InstructionAccount::readonly(token.address()),
            InstructionAccount::writable(payer.address()),
            InstructionAccount::writable(template.address()),
        ];
        let data = [ix::CLOSE_REQUEST];
        let view = InstructionView { program_id: sol.address(), data: &data, accounts: &metas };
        let b = [bump];
        let seeds = [Seed::from(L::SEED), Seed::from(&b)];
        invoke_signed(&view, &[&*consumer, &*request, &*escrow, &*token_acc, &*mint, &*token, &*payer, &*template], &[Signer::from(&seeds)])
    }

    fn use_answer(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [consumer, request] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        take_answer(id, consumer, request, d, |c, _, ans_seat| if ans_seat == arr::<32>(c, L::SEAT)? { Ok(()) } else { Err(ProgramError::Custom(2)) })
    }

    /// `UseAttested`: the answer was released by a seat attested under the policy, any such seat,
    /// by the appraisal `Commit` copied into the request. No record, no seat account and no clock
    /// is read: what became of the seat since its release (expired, closed, its registration
    /// lapsed, its record closed) does not change whether its answer is taken.
    fn use_attested(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        use super::attested_policy as P;
        let [consumer, request, policy] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        if !policy.owned_by(id) || policy.data_len() != P::LEN {
            return Err(STATE);
        }
        let pinned = {
            let p = policy.try_borrow()?;
            // At its PDA, by the bump it stores.
            if Address::create_program_address(&[P::SEED, &[p[P::BUMP]]], id).ok().as_ref() != Some(policy.address()) {
                return Err(STATE);
            }
            P::Policy::read(&p).ok_or(STATE)?
        };
        let want = pinned.want();
        take_answer(id, consumer, request, d, |_, r, _| {
            super::attested::check_attested(r, &want).map(|_| ()).map_err(|r| ProgramError::Custom(10 + r as u32))
        })
    }

    /// `InitAttested`: the upgrade authority pins the attested-seat policy, once.
    fn init_attested(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        use super::attested_policy as P;
        let [authority, policy, _system, program_data] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        check_upgrade_authority(id, authority, program_data)?;
        let account = P::account(d).ok_or(BAD)?;
        let (addr, bump) = Address::find_program_address(&[P::SEED], id);
        if policy.address() != &addr || !policy.owned_by(&pinocchio_system::ID) || policy.data_len() != 0 {
            return Err(ProgramError::InvalidSeeds);
        }
        let b = [bump];
        let seeds = [Seed::from(P::SEED), Seed::from(&b)];
        create(id, authority, policy, P::LEN, &[Signer::from(&seeds)])?;
        let mut p = policy.try_borrow_mut()?;
        p.copy_from_slice(&account);
        p[P::BUMP] = bump;
        Ok(())
    }

    /// `SetAttested`: the upgrade authority replaces the whole pinned policy in one transaction: an
    /// image added at a release, a platform before the seats reboot into new firmware, one dropped
    /// or the TCB date raised on disclosure day.
    fn set_attested(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        use super::attested_policy as P;
        let [authority, policy, program_data] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        check_upgrade_authority(id, authority, program_data)?;
        let account = P::account(d).ok_or(BAD)?;
        let (addr, bump) = Address::find_program_address(&[P::SEED], id);
        if policy.address() != &addr || !policy.owned_by(id) || policy.data_len() != P::LEN {
            return Err(ProgramError::InvalidSeeds);
        }
        let mut p = policy.try_borrow_mut()?;
        p.copy_from_slice(&account);
        p[P::BUMP] = bump;
        Ok(())
    }

    /// `CloseConsumer`: the admin closes the consumer account and the attested policy, if there is
    /// one, their rent to the admin.
    fn close_consumer(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        use super::attested_policy as P;
        let [admin, policy, consumer] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        consumer_ok(id, consumer)?;
        if !d.is_empty() {
            return Err(BAD);
        }
        if !admin.is_signer() || consumer.try_borrow()?[L::ADMIN..L::ADMIN + 32] != *admin.address().as_array() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        let (paddr, _) = Address::find_program_address(&[P::SEED], id);
        if policy.address() != &paddr {
            return Err(ProgramError::InvalidSeeds);
        }
        if policy.owned_by(id) {
            close_into(policy, admin)?;
        }
        close_into(consumer, admin)
    }

    /// All of `from`'s lamports to `to`, and `from` closed.
    fn close_into(from: &mut AccountView, to: &mut AccountView) -> ProgramResult {
        to.set_lamports(to.lamports().checked_add(from.lamports()).ok_or(ProgramError::ArithmeticOverflow)?);
        from.set_lamports(0);
        from.close()
    }

    /// Every check of `Use` but the seat's, which `seat_ok(consumer data, request data, the
    /// answer's seat)` makes, then the price is stored.
    fn take_answer(
        id: &Address,
        consumer: &mut AccountView,
        request: &AccountView,
        d: &[u8],
        seat_ok: impl FnOnce(&[u8], &[u8], [u8; 32]) -> ProgramResult,
    ) -> ProgramResult {
        consumer_ok(id, consumer)?;
        let nonce: [u8; 8] = arr(d, 0)?;
        let c = consumer.try_borrow()?;
        // The read path: the account is sol-pqtlsn's, at the request PDA of (this consumer, nonce),
        // by the bump the request stores.
        if !request.owned_by(&BASE) {
            return Err(STATE);
        }
        let r = request.try_borrow()?;
        let bump = [*r.get(account::request::BUMP).ok_or(STATE)?];
        if Address::create_program_address(&[account::REQUEST_SEED, consumer.address().as_ref(), &nonce, &bump], &BASE).ok().as_ref()
            != Some(request.address())
        {
            return Err(STATE);
        }
        let ans = account::answer(&r).ok_or(ProgramError::Custom(1))?;
        // The server, the template and the very query this consumer asks: an answer to another
        // question (another JSON pointer on the same server) is not this one. And the seat it
        // trusts, for a request it made. Either engine: no forged answer survives the asymmetric
        // one either.
        if ans.server_id != arr::<32>(&c, L::SERVER_ID)?
            || ans.template != arr::<32>(&c, L::TEMPLATE)?
            || ans.query.get(..L::QUERY_LEN) != Some(&c[L::QUERY..L::QUERY + L::QUERY_LEN])
            || ans.kind != pqtlsn_sol_extract::TYPE_NUMBER
            || ans.requester != *consumer.address().as_array()
        {
            return Err(ProgramError::Custom(2));
        }
        seat_ok(&c, &r, ans.seat)?;
        // Never older than the price it holds (sol-review-3 L3): anyone may call this with any
        // fulfilled request of this consumer still inside the age limit.
        if ans.date_unix <= u64::from_le_bytes(arr(&c, L::PRICE_DATE)?) {
            return Err(ProgramError::Custom(5));
        }
        // Not after the chain's clock (review K6): a future Date passes any age limit and, held,
        // would refuse every honest newer answer until the clock reached it.
        let now = Clock::get()?.unix_timestamp;
        let age = u64::try_from(now).ok().and_then(|n| n.checked_sub(ans.date_unix)).ok_or(ProgramError::Custom(3))?;
        if age > u64::from(u32::from_le_bytes(arr(&c, L::MAX_AGE)?)) {
            return Err(ProgramError::Custom(3));
        }
        let micro = super::parse_micro(ans.value).ok_or(ProgramError::Custom(4))?;
        let (date, slot) = (ans.date_unix, ans.slot);
        drop(r);
        drop(c);
        let mut c = consumer.try_borrow_mut()?;
        c[L::PRICE_MICRO..L::PRICE_MICRO + 8].copy_from_slice(&micro.to_le_bytes());
        c[L::PRICE_DATE..L::PRICE_DATE + 8].copy_from_slice(&date.to_le_bytes());
        c[L::PRICE_SLOT..L::PRICE_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::attested::AttestWant;
    use super::attested_policy as P;

    fn full() -> AttestWant<'static> {
        AttestWant {
            root: [7; 32],
            images: &[[1; 32], [2; 32], [3; 32], [4; 32]],
            platforms: &[[0x11; 32], [0x12; 32], [0x13; 32], [0x14; 32]],
            min_tcb_date: 1_710_288_000,
            up_to_date_only: true,
            min_tcb_eval: 20,
            refused_advisories: &[1312, 42, 3, 4, 5, 6, 7, 65_535],
            fmspcs: &[[0xb0, 0xc0, 0x6f, 0, 0, 0], [9; 6]],
            ppid_hashes: &[[0x50; 32], [0x51; 32]],
            mrowners: &[[0x60; 48], [0x61; 48]],
            classical_until: 1_900_000_000,
        }
    }

    /// What `InitAttested` stores is what `UseAttested` checks: every field of the policy comes
    /// back from the account as it went into the instruction.
    #[test]
    fn the_stored_policy_is_the_one_given() {
        let least = AttestWant {
            images: &[[1; 32]],
            platforms: &[[0x11; 32]],
            refused_advisories: &[],
            fmspcs: &[],
            ppid_hashes: &[],
            mrowners: &[],
            up_to_date_only: false,
            classical_until: i64::MAX,
            ..full()
        };
        let one_each = AttestWant { refused_advisories: &[9], fmspcs: &[[1; 6]], ppid_hashes: &[[2; 32]], mrowners: &[[3; 48]], ..least };
        for (w, len) in [(full(), P::INIT_MAX), (least, P::INIT_FIXED + 64), (one_each, P::INIT_FIXED + 64 + 2 + 6 + 32 + 48)] {
            let mut d = [0u8; P::INIT_MAX];
            let n = P::init_data(&w, &mut d).unwrap();
            assert_eq!(n, len);
            let account = P::account(&d[..n]).unwrap();
            assert_eq!(account.len(), P::LEN);
            assert_eq!(P::Policy::read(&account).unwrap().want(), w);
        }
        assert_eq!(P::LEN, 516);
    }

    /// `Ask` has room for the request of the largest terms `Init` accepts (a 255-byte name and
    /// URL) and for the `Write` of its longest template: one byte short, such a consumer could
    /// never ask.
    #[test]
    fn ask_fits_the_largest_terms_init_accepts() {
        use super::layout as L;
        use pqtlsn_sol_wire::{account::request as rq, ix};
        let (name, tpl, url, query) = ([b'n'; L::MAX_NAME], [b't'; L::MAX_TEMPLATE], [b'u'; L::MAX_URL], [0u8; L::QUERY_LEN]);
        let mut w = [0u8; super::WRITE_DATA_LEN];
        assert_eq!(ix::write(&mut w, 0, &tpl), Some(super::WRITE_DATA_LEN));
        const { assert!(L::MAX_TEMPLATE <= rq::MAX_TEMPLATE) };
        let req = ix::CreateRequest {
            nonce: u64::MAX,
            prover_fee: 1,
            seat_fee: 1,
            deadline_slot: 1,
            mode: rq::MODE_POOL,
            prover_pay: rq::PAY_ON_MATCH,
            check: 0,
            engines: super::ENGINES,
            answer: 0,
            suite: rq::SUITE_CHACHA20_POLY1305,
            recipient: [0; 32],
            n_requests: 1,
            max_response_records: rq::LARGEST_RECORDS,
            max_response_bytes: rq::MAX_BUFFER,
            provers: &[],
            spki_sha256: [0; 32],
            server_name: &name,
            template: [0; 32],
            url: &url,
            query: &query,
        };
        let mut data = [0u8; super::ASK_DATA_LEN];
        assert_eq!(req.encode(ix::RequestBumps::default(), &mut data), Some(super::ASK_DATA_LEN));
        assert_eq!(req.len(), super::ASK_DATA_LEN);
        assert!(ix::CreateRequest::parse(&data[1..]).is_some());
    }

    #[test]
    fn init_attested_data_is_exact() {
        let mut d = [0u8; P::INIT_MAX];
        let n = P::init_data(&full(), &mut d).unwrap();
        assert!(P::account(&d[..n - 1]).is_none(), "a list cut short");
        let at = |o: usize| o - P::ROOT;
        for (count, max) in [
            (P::N_IMAGES, P::MAX_IMAGES),
            (P::N_PLATFORMS, P::MAX_PLATFORMS),
            (P::N_ADVISORIES, P::MAX_ADVISORIES),
            (P::N_FMSPCS, P::MAX_PINS),
            (P::N_PPID_HASHES, P::MAX_PINS),
            (P::N_MROWNERS, P::MAX_PINS),
        ] {
            let mut over = [0u8; P::INIT_MAX + 64];
            over[..n].copy_from_slice(&d);
            over[at(count)] = max as u8 + 1;
            assert!((0..=64).all(|extra| P::account(&over[..n + extra]).is_none()), "count at {count} over its maximum");
            let mut under = d;
            under[at(count)] -= 1;
            assert!(P::account(&under[..n]).is_none(), "bytes after the lists");
        }
        // The image list last moved to the end would misplace every list; a zero count with its
        // bytes removed is the honest shape, and it is still refused: an image on no platform, or
        // a platform for no image, accepts nothing.
        for (count, at_list, len) in [(P::N_IMAGES, P::IMAGES, 4 * 32), (P::N_PLATFORMS, P::PLATFORMS, 4 * 32)] {
            let mut none = [0u8; P::INIT_MAX];
            none[..n].copy_from_slice(&d[..n]);
            none[at(count)] = 0;
            let (from, to) = (at(at_list), at(at_list) + len);
            none.copy_within(to..n, from);
            assert!(P::account(&none[..n - len]).is_none(), "count at {count} zero: refused at Init");
        }
        let mut flag = d;
        flag[at(P::UP_TO_DATE_ONLY)] = 2;
        assert!(P::account(&flag[..n]).is_none());
        let mut pad = d;
        pad[at(P::IMAGES) - 1] = 1;
        assert!(P::account(&pad[..n]).is_none());
        // Lists longer than the account holds are refused when the data is made.
        let five = [[0u8; 32]; 5];
        assert!(P::init_data(&AttestWant { images: &five, ..full() }, &mut d).is_none());
        assert!(P::init_data(&AttestWant { platforms: &five, ..full() }, &mut d).is_none());
        assert!(P::init_data(&AttestWant { images: &[], ..full() }, &mut d).is_none());
        assert!(P::init_data(&AttestWant { platforms: &[], ..full() }, &mut d).is_none());
        assert!(P::init_data(&AttestWant { fmspcs: &[[0; 6]; 3], ..full() }, &mut d).is_none());
        // Another account is not a policy.
        let mut account = P::account(&d[..n]).unwrap();
        account[7] ^= 1;
        assert!(P::Policy::read(&account).is_none());
        assert!(P::Policy::read(&[0u8; P::LEN - 1]).is_none());
    }

    #[test]
    fn parse_micro_is_strict() {
        assert_eq!(super::parse_micro(b"0.0421"), Some(42_100));
        assert_eq!(super::parse_micro(b"12"), Some(12_000_000));
        for bad in [&b""[..], b".5", b"1.", b"-1", b"1e3", b"0.0000001", b"1.2.3"] {
            assert_eq!(super::parse_micro(bad), None, "{bad:?}");
        }
    }
}
