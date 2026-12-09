//! An example consumer of sol-pqtlsn, meant to be copied. Its upgrade authority, once, pins which
//! sol-pqtlsn program, which server (`server_id`: name and key together), which request template,
//! which query and which request terms it trusts, and who may ask. Asking is by CPI with the
//! consumer's PDA as the requester (so the request account's address is derivable from the consumer
//! and a nonce), every term from the consumer account; only the pinned admin may ask, since the fee
//! comes from the consumer's token account. The answer is read straight from the request account
//! with no CPI: owner, address, state, server, template, the query itself, the value's type and
//! freshness are checked, and a JSON number such as `0.0421` is stored as an integer in
//! millionths.
//!
//! Instructions (`tag u8` first):
//! * 0 `Init {sol_program (32), server_id (32), template (32), max_age_s u32, require_authenticated
//!   u8, fee u64, bond u64, deadline_slots u64, claim_window u64, admin (32), url_len u16, url,
//!   query}` `[authority s w, consumer w, system, program_data]`, `authority` the consumer program's
//!   upgrade authority (named by its ProgramData account);
//! * 1 `Ask {nonce u64}` `[admin s w, consumer, request w, escrow w, server, seat_set w,
//!   consumer_token w, mint, token_program, system, sol_program, sol_config]`: the admin pays the
//!   request's rent;
//! * 2 `Use {nonce u64}` `[consumer w, request]`;
//! * 3 `Close {}` `[admin s, consumer, request w, escrow w, consumer_token w, mint,
//!   token_program, payer w, sol_program]`: once the request settled (and its answer was used, if
//!   it had one), the admin closes it by CPI with the consumer's PDA as the requester; what the
//!   escrow still holds goes to the consumer's token account, the rent to `payer`, the account that
//!   paid it when the request was asked.
#![cfg_attr(target_os = "solana", no_std)]

/// Consumer account layout.
pub mod layout {
    pub const MAGIC: [u8; 8] = *b"PQSLCON3";
    pub const SOL_PROGRAM: usize = 8;
    pub const SERVER_ID: usize = 40;
    pub const TEMPLATE: usize = 72;
    pub const MAX_AGE: usize = 104; // u32
    pub const BUMP: usize = 108; // u8
    pub const REQUIRE_AUTHENTICATED: usize = 109; // u8
    pub const URL_LEN: usize = 110; // u16
    pub const ADMIN: usize = 112; // 32
    pub const FEE: usize = 144; // u64
    pub const BOND: usize = 152; // u64
    pub const DEADLINE_SLOTS: usize = 160; // u64
    pub const CLAIM_WINDOW: usize = 168; // u64
    pub const PRICE_MICRO: usize = 176; // u64
    pub const PRICE_DATE: usize = 184; // u64, the server's Date
    pub const PRICE_SLOT: usize = 192; // u64
    /// The seat set this consumer trusts, and the least threshold it takes an answer under.
    pub const SEAT_SET: usize = 200; // 32
    pub const MIN_THRESHOLD: usize = 232; // u8
    pub const QUERY: usize = 240; // QUERY_LEN
    pub const QUERY_LEN: usize = core::mem::size_of::<pqtlsn_sol_extract::Query>();
    pub const URL: usize = QUERY + QUERY_LEN; // up to MAX_URL
    pub const MAX_URL: usize = pqtlsn_sol_wire::account::request::MAX_URL;
    pub const LEN: usize = URL + MAX_URL;
    pub const SEED: &[u8] = b"consumer";
    /// `Init` data before the URL: everything from `sol_program` to `url_len`.
    pub const INIT_FIXED: usize = 32 * 3 + 4 + 1 + 8 * 4 + 32 + 32 + 1 + 2;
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

    fn init(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [authority, consumer, _system, program_data] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        check_upgrade_authority(id, authority, program_data)?;
        let url_len = usize::from(u16::from_le_bytes(arr(d, L::INIT_FIXED - 2)?));
        if url_len > L::MAX_URL || d.len() != L::INIT_FIXED + url_len + L::QUERY_LEN {
            return Err(BAD);
        }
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
        // sol_program, server_id, template, max_age.
        c[L::SOL_PROGRAM..L::MAX_AGE + 4].copy_from_slice(&d[..100]);
        c[L::BUMP] = bump;
        c[L::REQUIRE_AUTHENTICATED] = d[100];
        c[L::FEE..L::CLAIM_WINDOW + 8].copy_from_slice(&d[101..133]);
        c[L::ADMIN..L::ADMIN + 32].copy_from_slice(&d[133..165]);
        c[L::SEAT_SET..L::SEAT_SET + 32].copy_from_slice(&d[165..197]);
        c[L::MIN_THRESHOLD] = d[197];
        c[L::URL_LEN..L::URL_LEN + 2].copy_from_slice(&d[198..200]);
        c[L::URL..L::URL + url_len].copy_from_slice(&d[200..200 + url_len]);
        c[L::QUERY..L::QUERY + L::QUERY_LEN].copy_from_slice(&d[200 + url_len..]);
        Ok(())
    }

    /// The admin asks; every term of the request is the consumer's.
    fn ask(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [admin, consumer, request, escrow, server, seat_set, token_acc, mint, token, system, sol, sol_config] = a else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        consumer_ok(id, consumer)?;
        let nonce: [u8; 8] = arr(d, 0)?;
        if d.len() != 8 {
            return Err(BAD);
        }
        let mut data = [0u8; 1 + 75 + L::MAX_URL + L::QUERY_LEN];
        let (bump, n) = {
            let c = consumer.try_borrow()?;
            if !admin.is_signer() || c[L::ADMIN..L::ADMIN + 32] != *admin.address().as_array() {
                return Err(ProgramError::MissingRequiredSignature);
            }
            if sol.address().as_array() != &arr::<32>(&c, L::SOL_PROGRAM)? {
                return Err(ProgramError::IncorrectProgramId);
            }
            if seat_set.address().as_array() != &arr::<32>(&c, L::SEAT_SET)? {
                return Err(STATE);
            }
            let deadline = Clock::get()?.slot.saturating_add(u64::from_le_bytes(arr(&c, L::DEADLINE_SLOTS)?));
            let url_len = usize::from(u16::from_le_bytes(arr(&c, L::URL_LEN)?));
            // CREATE_REQUEST: nonce, fee, bond, deadline, require_authenticated, template, url_len,
            // url, claim_window, query.
            data[0] = ix::CREATE_REQUEST;
            data[1..9].copy_from_slice(&nonce);
            data[9..25].copy_from_slice(&c[L::FEE..L::FEE + 16]);
            data[25..33].copy_from_slice(&deadline.to_le_bytes());
            data[33] = c[L::REQUIRE_AUTHENTICATED];
            data[34..66].copy_from_slice(&c[L::TEMPLATE..L::TEMPLATE + 32]);
            data[66..68].copy_from_slice(&c[L::URL_LEN..L::URL_LEN + 2]);
            data[68..68 + url_len].copy_from_slice(&c[L::URL..L::URL + url_len]);
            let at = 68 + url_len;
            data[at..at + 8].copy_from_slice(&c[L::CLAIM_WINDOW..L::CLAIM_WINDOW + 8]);
            data[at + 8..at + 8 + L::QUERY_LEN].copy_from_slice(&c[L::QUERY..L::QUERY + L::QUERY_LEN]);
            (c[L::BUMP], at + 8 + L::QUERY_LEN)
        };
        let metas = [
            InstructionAccount::writable_signer(admin.address()),
            InstructionAccount::readonly_signer(consumer.address()),
            InstructionAccount::writable(request.address()),
            InstructionAccount::writable(escrow.address()),
            InstructionAccount::readonly(server.address()),
            InstructionAccount::writable(seat_set.address()),
            InstructionAccount::writable(token_acc.address()),
            InstructionAccount::readonly(mint.address()),
            InstructionAccount::readonly(token.address()),
            InstructionAccount::readonly(system.address()),
            InstructionAccount::readonly(sol_config.address()),
        ];
        let view = InstructionView { program_id: sol.address(), data: &data[..n], accounts: &metas };
        let b = [bump];
        let seeds = [Seed::from(L::SEED), Seed::from(&b)];
        invoke_signed(
            &view,
            &[&*admin, &*consumer, &*request, &*escrow, &*server, &*seat_set, &*token_acc, &*mint, &*token, &*system, &*sol_config],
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
        // question (another JSON pointer on the same server) is not this one. And the seats it
        // trusts, at its threshold, under the engine it requires, for a request it made.
        if ans.server_id != arr::<32>(&c, L::SERVER_ID)?
            || ans.template != arr::<32>(&c, L::TEMPLATE)?
            || ans.query.get(..L::QUERY_LEN) != Some(&c[L::QUERY..L::QUERY + L::QUERY_LEN])
            || ans.kind != pqtlsn_sol_extract::TYPE_NUMBER
            || ans.seat_set != arr::<32>(&c, L::SEAT_SET)?
            || ans.threshold < c[L::MIN_THRESHOLD]
            || (c[L::REQUIRE_AUTHENTICATED] != 0 && ans.engine != pqtlsn_sol_wire::statement::ENGINE_AUTHENTICATED_SHARED)
            || ans.requester != *consumer.address().as_array()
        {
            return Err(ProgramError::Custom(2));
        }
        // Never older than the price it holds (sol-review-3 L3): anyone may call this with any
        // fulfilled request of this consumer still inside the age limit.
        if ans.date_unix <= u64::from_le_bytes(arr(&c, L::PRICE_DATE)?) {
            return Err(ProgramError::Custom(5));
        }
        let now = Clock::get()?.unix_timestamp;
        if now.saturating_sub(ans.date_unix as i64) > i64::from(u32::from_le_bytes(arr(&c, L::MAX_AGE)?)) {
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
