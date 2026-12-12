//! The two-sided escrow's client (`sol/escrow`, `docs/ESCROW.md`): its PDAs and instructions, and
//! the names of its rules and states (`pqtlsn-sol escrow` is `cli::escrow`).

use crate::{r, rs, w, ws, SYSTEM, TOKEN_2022};
use pqtlsn_escrow::layout::{bet as B, vault as V};
use pqtlsn_escrow::{rule, Propose};
use pqtlsn_sol_seat::soltx::{Address, Instruction};

/// The escrow program's PDAs and instructions, its vaults of the deployment's DREGG mint, reading
/// the base program `base` (whose attestation accounts evidence takes).
#[derive(Clone, Copy, Debug)]
pub struct EscrowIx {
    pub program: Address,
    pub mint: Address,
    pub base: Address,
}

impl EscrowIx {
    #[must_use]
    pub fn bet(&self, party_a: &Address, party_b: &Address, id: u64) -> Address {
        crate::pda(&[B::SEED, party_a.as_ref(), party_b.as_ref(), &id.to_le_bytes()], &self.program)
    }
    #[must_use]
    pub fn vault(&self, bet: &Address) -> Address {
        crate::pda(&[V::SEED, bet.as_ref()], &self.program)
    }

    /// `Propose`: `seats` is A's own seat, B's own seat, then the neutral ones.
    #[must_use]
    pub fn propose(&self, party_a: Address, a_token: Address, seats: &[Address], p: &Propose<'_>) -> Instruction {
        let bet = self.bet(&party_a, &p.party_b, p.id);
        let mut data = vec![0u8; 1 + Propose::MAX_LEN];
        let n = p.encode(&mut data[1..]).expect("terms within their limits");
        data.truncate(1 + n);
        let mut accounts = vec![ws(party_a), w(bet), w(self.vault(&bet)), w(a_token), r(self.mint), r(TOKEN_2022), r(SYSTEM)];
        accounts.extend(seats.iter().map(|s| r(*s)));
        Instruction { program: self.program, accounts, data }
    }

    #[must_use]
    pub fn accept(&self, party_b: Address, bet: Address, b_token: Address, terms_hash: &[u8; 32]) -> Instruction {
        let accounts = vec![rs(party_b), w(bet), w(self.vault(&bet)), w(b_token), r(self.mint), r(TOKEN_2022)];
        Instruction { program: self.program, accounts, data: [&[1u8][..], terms_hash].concat() }
    }

    fn close_like(&self, tag: u8, payer: Address, bet: Address, a_token: Address, party_a: Address) -> Instruction {
        let accounts = vec![rs(payer), w(bet), w(self.vault(&bet)), w(a_token), r(self.mint), r(TOKEN_2022), w(party_a)];
        Instruction { program: self.program, accounts, data: vec![tag] }
    }

    /// `CancelUnaccepted`, anyone after the accept deadline.
    #[must_use]
    pub fn cancel(&self, payer: Address, bet: Address, a_token: Address, party_a: Address) -> Instruction {
        self.close_like(2, payer, bet, a_token, party_a)
    }

    /// `Submit` the reading `request`, served by `seat` (its attestation account beside it, which the
    /// program reads for a seat the bet does not list).
    #[must_use]
    pub fn submit(&self, payer: Address, bet: Address, request: Address, seat: Address) -> Instruction {
        let record = crate::attest::attestation_address(&self.base, &seat);
        Instruction { program: self.program, accounts: vec![rs(payer), w(bet), r(request), r(record)], data: vec![3] }
    }

    #[must_use]
    pub fn concede(&self, loser: Address, bet: Address, winner_token: Address) -> Instruction {
        let accounts = vec![rs(loser), w(bet), w(self.vault(&bet)), w(winner_token), r(self.mint), r(TOKEN_2022)];
        Instruction { program: self.program, accounts, data: vec![4] }
    }

    #[must_use]
    pub fn settle(&self, payer: Address, bet: Address, a_token: Address, b_token: Address) -> Instruction {
        let accounts = vec![rs(payer), w(bet), w(self.vault(&bet)), w(a_token), w(b_token), r(self.mint), r(TOKEN_2022)];
        Instruction { program: self.program, accounts, data: vec![5] }
    }

    /// `Close`, anyone once settled or refunded.
    #[must_use]
    pub fn close(&self, payer: Address, bet: Address, a_token: Address, party_a: Address) -> Instruction {
        self.close_like(6, payer, bet, a_token, party_a)
    }

    /// `Settle` and `Close` of `bet` in one transaction: the stakes paid and the rent of the bet and
    /// its vault back to A at once. One legacy transaction carries both (ten accounts with the
    /// compute budget's), with room for the parties' token accounts made beside them.
    #[must_use]
    pub fn settle_and_close(&self, payer: Address, bet: Address, a_token: Address, b_token: Address, party_a: Address) -> [Instruction; 2] {
        [self.settle(payer, bet, a_token, b_token), self.close(payer, bet, a_token, party_a)]
    }
}

#[must_use]
pub fn rule_name(r: u8) -> &'static str {
    match r {
        rule::GE => "value >= strike",
        rule::GT => "value > strike",
        rule::LE => "value <= strike",
        rule::LT => "value < strike",
        rule::EQ => "value == strike (bytes)",
        _ => "?",
    }
}

#[must_use]
pub fn state_name(s: u8) -> &'static str {
    ["PROPOSED", "ACTIVE", "WINDOW", "SETTLED", "REFUNDED"].get(usize::from(s)).copied().unwrap_or("?")
}
