//! The conditional payments' client (`sol/escrow`, `docs/ESCROW.md`): its PDAs and instructions,
//! and the names of its conditions, states and rows (`pqtlsn-sol escrow` is `cli::escrow`).

use crate::{r, rs, w, ws, SYSTEM, TOKEN_2022};
use pqtlsn_escrow::layout::{payment as P, vault as V};
use pqtlsn_escrow::{condition, row, Propose};
use pqtlsn_sol_seat::soltx::{Address, Instruction};

/// The escrow program's PDAs and instructions, its vaults of the deployment's DREGG mint.
#[derive(Clone, Copy, Debug)]
pub struct EscrowIx {
    pub program: Address,
    pub mint: Address,
}

impl EscrowIx {
    #[must_use]
    pub fn payment(&self, payer: &Address, payee: &Address, id: u64) -> Address {
        crate::pda(&[P::SEED, payer.as_ref(), payee.as_ref(), &id.to_le_bytes()], &self.program)
    }
    #[must_use]
    pub fn vault(&self, payment: &Address) -> Address {
        crate::pda(&[V::SEED, payment.as_ref()], &self.program)
    }

    /// `Propose`: `seats` is the payer's own seat (if the terms name one), then the neutral ones.
    #[must_use]
    pub fn propose(&self, payer: Address, payer_token: Address, seats: &[Address], p: &Propose<'_>) -> Instruction {
        let payment = self.payment(&payer, &p.payee, p.id);
        let mut data = vec![0u8; 1 + Propose::MAX_LEN];
        let n = p.encode(&mut data[1..]).expect("terms within their limits");
        data.truncate(1 + n);
        let mut accounts = vec![ws(payer), w(payment), w(self.vault(&payment)), w(payer_token), r(self.mint), r(TOKEN_2022), r(SYSTEM)];
        accounts.extend(seats.iter().map(|s| r(*s)));
        Instruction { program: self.program, accounts, data }
    }

    /// `Accept`: `payee_token` gives the payee's deposit (any account when it is zero: nothing moves).
    #[must_use]
    pub fn accept(&self, payee: Address, payment: Address, payee_token: Address, terms_hash: &[u8; 32]) -> Instruction {
        let accounts = vec![rs(payee), w(payment), w(self.vault(&payment)), w(payee_token), r(self.mint), r(TOKEN_2022)];
        Instruction { program: self.program, accounts, data: [&[1u8][..], terms_hash].concat() }
    }

    fn close_like(&self, tag: u8, any: Address, payment: Address, payer_token: Address, payer: Address) -> Instruction {
        let accounts = vec![rs(any), w(payment), w(self.vault(&payment)), w(payer_token), r(self.mint), r(TOKEN_2022), w(payer)];
        Instruction { program: self.program, accounts, data: vec![tag] }
    }

    /// `Cancel`, anyone after `accept_by` while unaccepted: the amount back to the payer.
    #[must_use]
    pub fn cancel(&self, any: Address, payment: Address, payer_token: Address, payer: Address) -> Instruction {
        self.close_like(2, any, payment, payer_token, payer)
    }

    /// `Submit` the reading `request` (a seat the payment does not list counts by the appraisal
    /// `Commit` copied into it).
    #[must_use]
    pub fn submit(&self, any: Address, payment: Address, request: Address) -> Instruction {
        Instruction { program: self.program, accounts: vec![rs(any), w(payment), r(request)], data: vec![3] }
    }

    /// `Concede`: the payer releases now (`to_token` the payee's), the payee refunds now
    /// (`to_token` the payer's).
    #[must_use]
    pub fn concede(&self, party: Address, payment: Address, to_token: Address) -> Instruction {
        let accounts = vec![rs(party), w(payment), w(self.vault(&payment)), w(to_token), r(self.mint), r(TOKEN_2022)];
        Instruction { program: self.program, accounts, data: vec![4] }
    }

    /// `Settle`: `to_token` is a DREGG account of whoever it pays (the payee on a release, the
    /// payer on a refund).
    #[must_use]
    pub fn settle(&self, any: Address, payment: Address, to_token: Address) -> Instruction {
        let accounts = vec![rs(any), w(payment), w(self.vault(&payment)), w(to_token), r(self.mint), r(TOKEN_2022)];
        Instruction { program: self.program, accounts, data: vec![5] }
    }

    /// `Close`, anyone once released or refunded.
    #[must_use]
    pub fn close(&self, any: Address, payment: Address, payer_token: Address, payer: Address) -> Instruction {
        self.close_like(6, any, payment, payer_token, payer)
    }

    /// `Settle` and `Close` of `payment` in one transaction: the vault paid and the rent of the
    /// payment and its vault back to the payer at once.
    #[must_use]
    pub fn settle_and_close(&self, any: Address, payment: Address, to_token: Address, payer_token: Address, payer: Address) -> [Instruction; 2] {
        [self.settle(any, payment, to_token), self.close(any, payment, payer_token, payer)]
    }
}

#[must_use]
pub fn condition_name(c: u8) -> &'static str {
    match c {
        condition::GE => "value >= target",
        condition::GT => "value > target",
        condition::LE => "value <= target",
        condition::LT => "value < target",
        condition::EQ => "value == target (bytes)",
        _ => "?",
    }
}

#[must_use]
pub fn state_name(s: u8) -> &'static str {
    ["PROPOSED", "ACTIVE", "RELEASED", "REFUNDED"].get(usize::from(s)).copied().unwrap_or("?")
}

#[must_use]
pub fn row_name(r: u8) -> &'static str {
    match r {
        row::CONCEDED => "conceded by a party",
        row::PAYER_SEAT => "the payer's own seat read the condition met",
        row::NEUTRAL => "q neutral seats read the condition met",
        row::DEADLINE => "no release by the deadline",
        _ => "?",
    }
}
