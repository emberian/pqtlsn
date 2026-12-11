//! An example consumer of sol-pqtlsn, meant to be copied. Its upgrade authority, once, pins which
//! sol-pqtlsn program, which server (its name and the key its certificate certifies), which request
//! template (its bytes), which query and which request terms it trusts, and who may ask. Asking is
//! by CPI with the consumer's PDA as the requester (so the request account's address is derivable
//! from the consumer and a nonce), every term from the consumer account, as a pool request any
//! prover may claim; only the pinned admin may ask, since the fees come from the consumer's token
//! account. The answer is read straight from the request account with no CPI: owner, address,
//! state, server, template, the query itself, the request's policy (a joint request, fully
//! disclosed), the seat, the requester, the value's type and freshness are checked, and a JSON number such as `0.0421` is stored as an
//! integer in millionths.
//!
//! Instructions (`tag u8` first):
//! * 0 `Init {sol_program (32), max_age_s u32, admin (32), prover_fee u64,
//!   seat_fee u64, deadline_slots u64, claim_window u64, seat (32), spki_sha256 (32),
//!   name_len u8, name, template_len u16, template, url_len u16, url, query}`
//!   `[authority s w, consumer w, system, program_data]`, `authority` the consumer program's
//!   upgrade authority (named by its ProgramData account);
//! * 1 `Ask {nonce u64}` `[admin s w, consumer, request w, escrow w, seat w, consumer_token w,
//!   mint, token_program, system, sol_program, builder_token]`: the admin pays the request's rent,
//!   the consumer's token account the fees and the builders' share of each (`builder_token`, the
//!   builders' associated token account, which the sol-pqtlsn program checks);
//! * 2 `Use {nonce u64}` `[consumer w, request]`;
//! * 3 `Close {}` `[admin s, consumer, request w, escrow w, consumer_token w, mint,
//!   token_program, payer w, sol_program]`: once the request settled (and its answer was used, if
//!   it had one), the admin closes it by CPI with the consumer's PDA as the requester; what the
//!   escrow still holds goes to the consumer's token account, the rent to `payer`, the account that
//!   paid it when the request was asked.
//! * 4 `InitAttested {root (32), min_tcb_date i64, up_to_date_only u8, max_age_s u32, n u8,
//!   measurements (n × 32, n ≤ 4)}` `[authority s w, policy w, system, program_data]`: the upgrade
//!   authority pins an attested-seat policy ([`attested`]) at the PDA [`attested_policy::SEED`].
//!   With it, a consumer `Init`ed with an all-zero seat asks any seat its admin names, and
//! * 5 `UseAttested {nonce u64}` `[consumer w, request, policy, seat, attestation]` takes the
//!   answer only if its seat is attested under the policy (`attested::check_attested`), with every
//!   other check of `Use`. A seat is then chosen by what it runs, not by its key.
#![cfg_attr(target_os = "solana", no_std)]

/// The checks a consumer of a FACT answer makes (design v4 §3.4), as a function its `Use` calls.
pub mod fact;

/// The checks a consumer accepting any attested seat makes, as a function its `UseAttested` calls.
pub mod attested;

/// The attested-seat policy account (`InitAttested`).
pub mod attested_policy {
    pub const MAGIC: [u8; 8] = *b"PQSLCAP1";
    pub const ROOT: usize = 8; // 32
    pub const MIN_TCB_DATE: usize = 40; // i64
    pub const UP_TO_DATE_ONLY: usize = 48; // u8
    pub const MAX_AGE: usize = 49; // u32
    pub const N: usize = 53; // u8
    pub const MEASUREMENTS: usize = 54; // MAX × 32
    pub const MAX: usize = 4;
    pub const LEN: usize = MEASUREMENTS + 32 * MAX;
    pub const SEED: &[u8] = b"attested-policy";
}

/// Consumer account layout.
pub mod layout {
    pub const MAGIC: [u8; 8] = *b"PQSLCON6";
    pub const SOL_PROGRAM: usize = 8;
    /// `pqtlsn_sol_wire::digest::server_id` of [`NAME`] and [`SPKI`], computed at `Init`.
    pub const SERVER_ID: usize = 40;
    /// `pqtlsn_sol_wire::digest::template_digest` of the template's bytes, computed at `Init`.
    pub const TEMPLATE: usize = 72;
    pub const MAX_AGE: usize = 104; // u32
    pub const BUMP: usize = 108; // u8
    pub const NAME_LEN: usize = 109; // u8
    pub const URL_LEN: usize = 110; // u16
    pub const ADMIN: usize = 112; // 32
    pub const PROVER_FEE: usize = 144; // u64
    pub const SEAT_FEE: usize = 152; // u64
    pub const DEADLINE_SLOTS: usize = 160; // u64
    pub const CLAIM_WINDOW: usize = 168; // u64
    pub const PRICE_MICRO: usize = 176; // u64
    pub const PRICE_DATE: usize = 184; // u64, the server's Date
    pub const PRICE_SLOT: usize = 192; // u64
    /// The seat this consumer trusts. Its address is the digest of its owner, genesis, first key
    /// and first expiry (`pqtlsn_sol_wire::account::seat::digest`), and a closed seat leaves a
    /// tombstone: this address never names another seat.
    pub const SEAT: usize = 200; // 32
    pub const SPKI: usize = 232; // 32
    pub const TEMPLATE_LEN: usize = 264; // u16
    pub const NAME: usize = 266; // up to MAX_NAME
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
    use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};
    use pqtlsn_sol_wire::{account, ix};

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
            _ => Err(BAD),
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

    impl pqtlsn_sol_wire::Keccak for Kec {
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
        // sol_program, max_age, admin, the four amounts and slot counts, seat, spki.
        let fixed = take(32 + 4 + 32 + 4 * 8 + 32 + 32)?;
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
        let spki: [u8; 32] = arr(fixed, 32 + 4 + 32 + 32 + 32)?;
        let server_id = pqtlsn_sol_wire::digest::server_id(&Kec, name, &spki).ok_or(BAD)?;
        let template = pqtlsn_sol_wire::digest::template_digest(&Kec, tpl);
        let (addr, bump) = Address::find_program_address(&[L::SEED], id);
        if consumer.address() != &addr || !consumer.owned_by(&pinocchio_system::ID) || consumer.data_len() != 0 {
            return Err(ProgramError::InvalidSeeds);
        }
        let b = [bump];
        let seeds = [Seed::from(L::SEED), Seed::from(&b)];
        let pda = [Signer::from(&seeds)];
        if consumer.lamports() > 0 {
            // Lamports sent to the address beforehand would make `CreateAccount` fail forever.
            let need = Rent::get()?.try_minimum_balance(L::LEN)?;
            if consumer.lamports() < need {
                Transfer { from: authority, to: consumer, lamports: need - consumer.lamports() }.invoke()?;
            }
            Allocate { account: consumer, space: L::LEN as u64 }.invoke_signed(&pda)?;
            Assign { account: consumer, owner: id }.invoke_signed(&pda)?;
        } else {
            CreateAccount::with_minimum_balance(authority, consumer, L::LEN as u64, id, None)?.invoke_signed(&pda)?;
        }
        let mut c = consumer.try_borrow_mut()?;
        c[..8].copy_from_slice(&L::MAGIC);
        c[L::SOL_PROGRAM..L::SOL_PROGRAM + 32].copy_from_slice(&fixed[..32]);
        c[L::MAX_AGE..L::MAX_AGE + 4].copy_from_slice(&fixed[32..36]);
        c[L::ADMIN..L::ADMIN + 32].copy_from_slice(&fixed[36..68]);
        c[L::PROVER_FEE..L::PROVER_FEE + 32].copy_from_slice(&fixed[68..100]);
        c[L::SEAT..L::SEAT + 32].copy_from_slice(&fixed[100..132]);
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

    /// The admin asks; every term of the request is the consumer's.
    fn ask(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [admin, consumer, request, escrow, seat, token_acc, mint, token, system, sol, builder] = a else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        consumer_ok(id, consumer)?;
        let nonce: [u8; 8] = arr(d, 0)?;
        if d.len() != 8 {
            return Err(BAD);
        }
        let mut data = [0u8; 1
            + 5 * 8
            + 1
            + 2
            + account::request::FACT_POLICY_LEN
            + 32
            + 32
            + 1
            + L::MAX_NAME
            + 32
            + 2
            + L::MAX_TEMPLATE
            + 2
            + L::MAX_URL
            + L::QUERY_LEN];
        let (bump, n) = {
            let c = consumer.try_borrow()?;
            if !admin.is_signer() || c[L::ADMIN..L::ADMIN + 32] != *admin.address().as_array() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if sol.address().as_array() != &arr::<32>(&c, L::SOL_PROGRAM)? {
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
            let tpl_len = usize::from(u16::from_le_bytes(arr(&c, L::TEMPLATE_LEN)?));
            let url_len = usize::from(u16::from_le_bytes(arr(&c, L::URL_LEN)?));
            let req = ix::CreateRequest {
                nonce: u64::from_le_bytes(nonce),
                prover_fee: u64_at(L::PROVER_FEE)?,
                seat_fee: u64_at(L::SEAT_FEE)?,
                deadline_slot: Clock::get()?.slot.saturating_add(u64_at(L::DEADLINE_SLOTS)?),
                claim_window: u64_at(L::CLAIM_WINDOW)?,
                mode: account::request::MODE_POOL,
                shape: pqtlsn_sol_wire::account::request::SHAPE_JOINT,
                disclosure: pqtlsn_sol_wire::account::request::DISCLOSE_FULL,
                // The consumer records only a matched value: an unmatched answer is worth nothing
                // to it, so it pays the prover only for a match (the seat is paid for its release
                // either way).
                prover_pay: pqtlsn_sol_wire::account::request::PAY_ON_MATCH,
                check: 0,
                fact_policy: [0; pqtlsn_sol_wire::account::request::FACT_POLICY_LEN],
                prover: [0; 32],
                spki_sha256: arr(&c, L::SPKI)?,
                server_name: &c[L::NAME..L::NAME + name_len],
                template: arr(&c, L::TEMPLATE)?,
                template_bytes: &c[L::TEMPLATE_BYTES..L::TEMPLATE_BYTES + tpl_len],
                url: &c[L::URL..L::URL + url_len],
                query: &c[L::QUERY..L::QUERY + L::QUERY_LEN],
            };
            (c[L::BUMP], req.encode(&mut data).ok_or(BAD)?)
        };
        let metas = [
            InstructionAccount::writable_signer(admin.address()),
            InstructionAccount::readonly_signer(consumer.address()),
            InstructionAccount::writable(request.address()),
            InstructionAccount::writable(escrow.address()),
            InstructionAccount::readonly(seat.address()),
            InstructionAccount::writable(token_acc.address()),
            InstructionAccount::readonly(mint.address()),
            InstructionAccount::readonly(token.address()),
            InstructionAccount::readonly(system.address()),
            InstructionAccount::readonly(builder.address()),
        ];
        let view = InstructionView { program_id: sol.address(), data: &data[..n], accounts: &metas };
        let b = [bump];
        let seeds = [Seed::from(L::SEED), Seed::from(&b)];
        invoke_signed(
            &view,
            &[&*admin, &*consumer, &*request, &*escrow, &*seat, &*token_acc, &*mint, &*token, &*system, &*builder],
            &[Signer::from(&seeds)],
        )
    }

    /// The admin closes a settled request of this consumer: the sol-pqtlsn program checks that it
    /// settled, that `payer` is the account that paid its rent, and that the token account is the
    /// consumer's.
    fn close(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [admin, consumer, request, escrow, token_acc, mint, token, payer, sol] = a else {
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
            if sol.address().as_array() != &arr::<32>(&c, L::SOL_PROGRAM)? {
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
        ];
        let data = [ix::CLOSE_REQUEST];
        let view = InstructionView { program_id: sol.address(), data: &data, accounts: &metas };
        let b = [bump];
        let seeds = [Seed::from(L::SEED), Seed::from(&b)];
        invoke_signed(&view, &[&*consumer, &*request, &*escrow, &*token_acc, &*mint, &*token, &*payer], &[Signer::from(&seeds)])
    }

    fn use_answer(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [consumer, request] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        take_answer(id, consumer, request, d, |c, ans_seat| if ans_seat == arr::<32>(c, L::SEAT)? { Ok(()) } else { Err(ProgramError::Custom(2)) })
    }

    /// `UseAttested`: the answer's seat is any seat attested under the policy.
    fn use_attested(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        use super::attested_policy as P;
        let [consumer, request, policy, seat, attestation] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        let (paddr, _) = Address::find_program_address(&[P::SEED], id);
        if policy.address() != &paddr || !policy.owned_by(id) || policy.data_len() != P::LEN {
            return Err(STATE);
        }
        let p = policy.try_borrow()?;
        if p[..8] != P::MAGIC {
            return Err(STATE);
        }
        let mut ms = [[0u8; 32]; P::MAX];
        let n = usize::from(p[P::N]).min(P::MAX);
        for (i, m) in ms.iter_mut().enumerate().take(n) {
            *m = arr(&p, P::MEASUREMENTS + 32 * i)?;
        }
        let want = super::attested::AttestWant {
            root: arr(&p, P::ROOT)?,
            measurements: &ms[..n],
            min_tcb_date: i64::from_le_bytes(arr(&p, P::MIN_TCB_DATE)?),
            up_to_date_only: p[P::UP_TO_DATE_ONLY] != 0,
            max_age_s: u32::from_le_bytes(arr(&p, P::MAX_AGE)?),
        };
        drop(p);
        let clock = Clock::get()?;
        take_answer(id, consumer, request, d, |c, ans_seat| {
            let sol = arr::<32>(c, L::SOL_PROGRAM)?;
            if seat.address().as_array() != &ans_seat {
                return Err(ProgramError::Custom(2));
            }
            let (expected, _) = Address::find_program_address(&[pqtlsn_sol_wire::attest::ATTEST_SEED, &ans_seat], &Address::new_from_array(sol));
            let (sd, ad) = (seat.try_borrow()?, attestation.try_borrow()?);
            super::attested::check_attested(
                &sol,
                &ans_seat,
                (seat.owner().as_array(), &sd),
                (attestation.owner().as_array(), attestation.address().as_array(), &ad),
                expected.as_array(),
                clock.slot,
                clock.unix_timestamp,
                &want,
            )
            .map(|_| ())
            .map_err(|r| ProgramError::Custom(10 + r as u32))
        })
    }

    /// `InitAttested`: the upgrade authority pins the attested-seat policy, once.
    fn init_attested(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        use super::attested_policy as P;
        let [authority, policy, _system, program_data] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        check_upgrade_authority(id, authority, program_data)?;
        let n = usize::from(*d.get(45).ok_or(BAD)?);
        if n == 0 || n > P::MAX || d.len() != 46 + 32 * n {
            return Err(BAD);
        }
        let (addr, bump) = Address::find_program_address(&[P::SEED], id);
        if policy.address() != &addr || !policy.owned_by(&pinocchio_system::ID) || policy.data_len() != 0 || policy.lamports() != 0 {
            return Err(ProgramError::InvalidSeeds);
        }
        let b = [bump];
        let seeds = [Seed::from(P::SEED), Seed::from(&b)];
        CreateAccount::with_minimum_balance(authority, policy, P::LEN as u64, id, None)?.invoke_signed(&[Signer::from(&seeds)])?;
        let mut p = policy.try_borrow_mut()?;
        p[..8].copy_from_slice(&P::MAGIC);
        // root (32), min_tcb_date (8), up_to_date_only (1), max_age_s (4), n (1), measurements.
        p[P::ROOT..P::ROOT + 45].copy_from_slice(&d[..45]);
        p[P::N] = n as u8;
        p[P::MEASUREMENTS..P::MEASUREMENTS + 32 * n].copy_from_slice(&d[46..]);
        Ok(())
    }

    /// Every check of `Use` but the seat's, which `seat_ok(consumer data, the answer's seat)` makes,
    /// then the price is stored.
    fn take_answer(
        id: &Address,
        consumer: &mut AccountView,
        request: &AccountView,
        d: &[u8],
        seat_ok: impl FnOnce(&[u8], [u8; 32]) -> ProgramResult,
    ) -> ProgramResult {
        consumer_ok(id, consumer)?;
        let nonce: [u8; 8] = arr(d, 0)?;
        let c = consumer.try_borrow()?;
        let sol = Address::new_from_array(arr::<32>(&c, L::SOL_PROGRAM)?);
        // The read path: the account is sol-pqtlsn's, at the request PDA of (this consumer, nonce).
        if !request.owned_by(&sol) {
            return Err(STATE);
        }
        let (expected, _) = Address::find_program_address(&[account::REQUEST_SEED, consumer.address().as_ref(), &nonce], &sol);
        if request.address() != &expected {
            return Err(STATE);
        }
        let r = request.try_borrow()?;
        let ans = account::answer(&r).ok_or(ProgramError::Custom(1))?;
        // The server, the template and the very query this consumer asks: an answer to another
        // question (another JSON pointer on the same server) is not this one. A joint request
        // with the response disclosed: a tail lets someone else choose the question's body, and
        // under a fact the value is the predicate's output byte, not the field. And the seat it
        // trusts, for a request it made. Either engine: no forged answer survives the asymmetric
        // one either.
        if ans.shape != account::request::SHAPE_JOINT
            || ans.disclosure != account::request::DISCLOSE_FULL
            || ans.server_id != arr::<32>(&c, L::SERVER_ID)?
            || ans.template != arr::<32>(&c, L::TEMPLATE)?
            || ans.query.get(..L::QUERY_LEN) != Some(&c[L::QUERY..L::QUERY + L::QUERY_LEN])
            || ans.kind != pqtlsn_sol_extract::TYPE_NUMBER
            || ans.requester != *consumer.address().as_array()
        {
            return Err(ProgramError::Custom(2));
        }
        seat_ok(&c, ans.seat)?;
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
    #[test]
    fn parse_micro_is_strict() {
        assert_eq!(super::parse_micro(b"0.0421"), Some(42_100));
        assert_eq!(super::parse_micro(b"12"), Some(12_000_000));
        for bad in [&b""[..], b".5", b"1.", b"-1", b"1e3", b"0.0000001", b"1.2.3"] {
            assert_eq!(super::parse_micro(bad), None, "{bad:?}");
        }
    }
}
