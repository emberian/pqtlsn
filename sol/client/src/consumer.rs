//! The example consumer's client (`sol/consumer`): its PDAs and the instructions after `Init` and
//! `Ask` (`pqtlsn-sol consumer` is `cli::consumer`).

use crate::{r, rs, w, ws, Ix, TOKEN_2022};
use pqtlsn_sol_consumer::{attested_policy as P, layout as L};
use pqtlsn_sol_seat::soltx::{Address, Instruction};

/// The example consumer `program`, asking and reading the base program `ix` builds for.
#[derive(Clone, Copy, Debug)]
pub struct ConsumerIx {
    pub program: Address,
    pub ix: Ix,
}

impl ConsumerIx {
    /// The consumer account `["consumer"]`.
    #[must_use]
    pub fn account(&self) -> Address {
        crate::pda(&[L::SEED], &self.program)
    }

    /// The attested-seat policy `["attested-policy"]`.
    #[must_use]
    pub fn policy(&self) -> Address {
        crate::pda(&[P::SEED], &self.program)
    }

    /// The request `(consumer, nonce)`.
    #[must_use]
    pub fn request(&self, nonce: u64) -> Address {
        self.ix.pdas.request(&self.account(), nonce)
    }

    /// `Use {nonce}`, anyone: the answer of request `(consumer, nonce)` from the seat it trusts.
    #[must_use]
    pub fn use_answer(&self, nonce: u64) -> Instruction {
        let accounts = vec![w(self.account()), r(self.request(nonce))];
        Instruction { program: self.program, accounts, data: [&[2u8][..], &nonce.to_le_bytes()].concat() }
    }

    /// `UseAttested {nonce}`, anyone: the answer if its seat was attested under the policy when
    /// it was committed (the appraisal `Commit` copied into the request).
    #[must_use]
    pub fn use_attested(&self, nonce: u64) -> Instruction {
        let accounts = vec![w(self.account()), r(self.request(nonce)), r(self.policy())];
        Instruction { program: self.program, accounts, data: [&[5u8][..], &nonce.to_le_bytes()].concat() }
    }

    /// The admin's `Close {}` of the settled request `req` by CPI: what its escrow holds to the
    /// consumer's DREGG account `consumer_token`, the rent of the request, its escrow and its
    /// template buffer to `payer` (the request's `PAYER`).
    #[must_use]
    pub fn close(&self, admin: Address, req: Address, consumer_token: Address, payer: Address) -> Instruction {
        let accounts = vec![
            rs(admin),
            r(self.account()),
            w(req),
            w(self.ix.pdas.escrow(&req)),
            w(consumer_token),
            r(self.ix.mint),
            r(TOKEN_2022),
            w(payer),
            r(self.ix.pdas.program),
            // Closed with the request, its rent to the payer.
            w(self.ix.pdas.template(&self.account(), &req)),
        ];
        Instruction { program: self.program, accounts, data: vec![3u8] }
    }

    /// The upgrade authority's `InitAttested` (`set` false) or `SetAttested` (`set` true) of the
    /// policy `want`; `None` if a list is longer than the policy holds, or no image or no platform
    /// is listed.
    #[must_use]
    pub fn attested_policy(&self, authority: Address, want: &pqtlsn_sol_consumer::attested::AttestWant<'_>, set: bool) -> Option<Instruction> {
        let mut body = [0u8; P::INIT_MAX];
        let n = P::init_data(want, &mut body)?;
        let data = [&[if set { 6u8 } else { 4 }][..], &body[..n]].concat();
        let mut accounts = vec![ws(authority), w(self.policy()), r(crate::SYSTEM), r(crate::program_data(&self.program))];
        if set {
            accounts.remove(2);
        }
        Some(Instruction { program: self.program, accounts, data })
    }

    /// The admin's `CloseConsumer {}`: the consumer account and the attested policy (if one was
    /// pinned) closed, their rent to the admin.
    #[must_use]
    pub fn close_consumer(&self, admin: Address) -> Instruction {
        Instruction { program: self.program, accounts: vec![ws(admin), w(self.policy()), w(self.account())], data: vec![7u8] }
    }

    /// What the admin sends once request `nonce` (its bytes `d`) concluded, in one transaction:
    /// `Use` (or `UseAttested` if `attested`), then `settle` (the base program's
    /// settlement and the DREGG accounts it pays into, made first; empty for a settled request),
    /// the response buffer's close (if it is still open: `CloseRequest` waits for it) and the
    /// consumer's `Close` of the request. Each part refused refuses the whole. One legacy
    /// transaction carries it (`consumer_program_asks_by_cpi_and_reads_the_answer_without_cpi`
    /// sends it so, the prover's and the seat owner's accounts made beside it).
    #[must_use]
    pub fn use_and_close(
        &self,
        admin: Address,
        nonce: u64,
        attested: bool,
        d: &[u8],
        settle: Vec<Instruction>,
        consumer_token: Address,
    ) -> Option<Vec<Instruction>> {
        use pqtlsn_sol_wire::account::request as rq;
        let req = self.request(nonce);
        let payer: Address = d.get(rq::PAYER..rq::PAYER + 32)?.try_into().ok()?;
        let mut ixs = vec![if attested { self.use_attested(nonce) } else { self.use_answer(nonce) }];
        ixs.extend(settle);
        ixs.extend(self.ix.close_open_buffer(req, d)?);
        ixs.push(self.close(admin, req, consumer_token, payer));
        Some(ixs)
    }
}
