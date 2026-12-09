//! An example consumer of sol-pqtlsn. It pins, once, which sol-pqtlsn program, which server
//! (`server_id`: name and key together) and which request template it trusts; asks for a value by
//! CPI with its own PDA as the requester (so the request account's address is derivable from the
//! consumer and a nonce); and later reads the answer straight from the request account, with no
//! CPI: owner, address, state, server, template and freshness are checked, and a JSON number such
//! as `0.0421` is stored as an integer in millionths.
//!
//! Instructions (`tag u8` first):
//! * 0 `Init {sol_program (32), server_id (32), template (32), max_age_s u32}`
//!   `[payer s w, consumer w, system]`
//! * 1 `Ask {nonce u64, fee u64, bond u64, deadline_slot u64, require_authenticated u8, url_len u16,
//!   url, claim_window u64, query}` `[payer s w, consumer, request w, escrow w, server, seat_set, consumer_token w,
//!   mint, token_program, system, sol_program]`
//! * 2 `Use {nonce u64}` `[consumer w, request]`
#![cfg_attr(target_os = "solana", no_std)]

/// Consumer account layout.
pub mod layout {
    pub const MAGIC: [u8; 8] = *b"PQSLCON1";
    pub const SOL_PROGRAM: usize = 8;
    pub const SERVER_ID: usize = 40;
    pub const TEMPLATE: usize = 72;
    pub const MAX_AGE: usize = 104; // u32
    pub const BUMP: usize = 108; // u8
    pub const PRICE_MICRO: usize = 112; // u64
    pub const PRICE_DATE: usize = 120; // u64, the server's Date
    pub const PRICE_SLOT: usize = 128; // u64
    pub const LEN: usize = 136;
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
        sysvars::{clock::Clock, Sysvar},
        AccountView, Address, ProgramResult,
    };
    use pinocchio_system::instructions::CreateAccount;
    use pqtlsn_sol_wire::{account, ix};

    #[cfg(not(feature = "no-entrypoint"))]
    pinocchio::nostd_panic_handler!();
    #[cfg(not(feature = "no-entrypoint"))]
    pinocchio::no_allocator!();
    #[cfg(not(feature = "no-entrypoint"))]
    pinocchio::program_entrypoint!(process, 11);

    const BAD: ProgramError = ProgramError::InvalidInstructionData;
    const STATE: ProgramError = ProgramError::InvalidAccountData;

    fn arr<const N: usize>(d: &[u8], at: usize) -> Result<[u8; N], ProgramError> {
        d.get(at..at + N).and_then(|s| s.try_into().ok()).ok_or(BAD)
    }

    pub fn process(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let (&op, d) = d.split_first().ok_or(BAD)?;
        match op {
            0 => init(id, a, d),
            1 => ask(id, a, d),
            2 => use_answer(id, a, d),
            _ => Err(BAD),
        }
    }

    fn consumer_ok(id: &Address, c: &AccountView) -> ProgramResult {
        if !c.owned_by(id) || c.data_len() != L::LEN || c.try_borrow()?[..8] != L::MAGIC {
            return Err(STATE);
        }
        Ok(())
    }

    fn init(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [payer, consumer, _system] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        if d.len() != 100 || !payer.is_signer() {
            return Err(BAD);
        }
        let (addr, bump) = Address::find_program_address(&[L::SEED], id);
        if consumer.address() != &addr {
            return Err(ProgramError::InvalidSeeds);
        }
        let b = [bump];
        let seeds = [Seed::from(L::SEED), Seed::from(&b)];
        CreateAccount::with_minimum_balance(payer, consumer, L::LEN as u64, id, None)?.invoke_signed(&[Signer::from(&seeds)])?;
        let mut c = consumer.try_borrow_mut()?;
        c[..8].copy_from_slice(&L::MAGIC);
        c[L::SOL_PROGRAM..L::SOL_PROGRAM + 100].copy_from_slice(d);
        c[L::BUMP] = bump;
        Ok(())
    }

    fn ask(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [payer, consumer, request, escrow, server, seat_set, token_acc, mint, token, system, sol] = a else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        consumer_ok(id, consumer)?;
        let (bump, sol_program) = {
            let c = consumer.try_borrow()?;
            (c[L::BUMP], arr::<32>(&c, L::SOL_PROGRAM)?)
        };
        if sol.address().as_array() != &sol_program {
            return Err(ProgramError::IncorrectProgramId);
        }
        // CREATE_REQUEST data: the template is the pinned one, everything else from `d`.
        let template = arr::<32>(&consumer.try_borrow()?, L::TEMPLATE)?;
        let mut data = [0u8; 1 + 33 + 32 + 2 + 238 + 8 + 196];
        if d.len() < 35 {
            return Err(BAD);
        }
        let url_len = usize::from(u16::from_le_bytes(arr(d, 33)?));
        let tail = d.get(35..).ok_or(BAD)?;
        let n = 1 + 33 + 32 + 2 + tail.len();
        if url_len > account::request::MAX_URL || n > data.len() {
            return Err(BAD);
        }
        data[0] = ix::CREATE_REQUEST;
        data[1..34].copy_from_slice(&d[..33]);
        data[34..66].copy_from_slice(&template);
        data[66..68].copy_from_slice(&d[33..35]);
        data[68..n].copy_from_slice(tail);
        let metas = [
            InstructionAccount::writable_signer(payer.address()),
            InstructionAccount::readonly_signer(consumer.address()),
            InstructionAccount::writable(request.address()),
            InstructionAccount::writable(escrow.address()),
            InstructionAccount::readonly(server.address()),
            InstructionAccount::readonly(seat_set.address()),
            InstructionAccount::writable(token_acc.address()),
            InstructionAccount::readonly(mint.address()),
            InstructionAccount::readonly(token.address()),
            InstructionAccount::readonly(system.address()),
        ];
        let view = InstructionView { program_id: sol.address(), data: &data[..n], accounts: &metas };
        let b = [bump];
        let seeds = [Seed::from(L::SEED), Seed::from(&b)];
        invoke_signed(
            &view,
            &[&*payer, &*consumer, &*request, &*escrow, &*server, &*seat_set, &*token_acc, &*mint, &*token, &*system],
            &[Signer::from(&seeds)],
        )
    }

    fn use_answer(id: &Address, a: &mut [AccountView], d: &[u8]) -> ProgramResult {
        let [consumer, request] = a else { return Err(ProgramError::NotEnoughAccountKeys) };
        consumer_ok(id, consumer)?;
        let nonce: [u8; 8] = arr(d, 0)?;
        let (sol_program, server_id, template, max_age) = {
            let c = consumer.try_borrow()?;
            (arr::<32>(&c, L::SOL_PROGRAM)?, arr::<32>(&c, L::SERVER_ID)?, arr::<32>(&c, L::TEMPLATE)?, u32::from_le_bytes(arr(&c, L::MAX_AGE)?))
        };
        let sol = Address::new_from_array(sol_program);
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
        if ans.server_id != server_id || ans.template != template || ans.kind != 2 {
            return Err(ProgramError::Custom(2));
        }
        let now = Clock::get()?.unix_timestamp;
        if now.saturating_sub(ans.date_unix as i64) > i64::from(max_age) {
            return Err(ProgramError::Custom(3));
        }
        let micro = super::parse_micro(ans.value).ok_or(ProgramError::Custom(4))?;
        let (date, slot) = (ans.date_unix, ans.slot);
        drop(r);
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
