//! The prover's commitment, sent by the prover itself ([`crate::soltx`]): its buffer's creation,
//! the writes of the seat's endorsement and the response records, and the one `Commit` (the
//! statement, the pad and `R`, with the bond for a bonded request), in as few waits for the cluster
//! as the transaction size allows ([`upload`]); and [`TxCommitter`], the [`Committer`] that sends
//! them through the prover's [`RpcChain`]. The account lists are `pqtlsn_sol_wire::ix`'s.

use crate::chain::{holds, lands_before, wait_committed, ChainView, Committer, RpcChain, Submission, OTHER_COMMITMENT};
use crate::soltx::{self, AccountMeta, Address, Instruction, Keypair, TxError};
use pqtlsn_crypto::platform::{sleep, Duration, Instant};
use pqtlsn_mpc::error::{MpcError, Result};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::ix;
use pqtlsn_sol_wire::release::Endorsement;
use std::sync::Arc;

/// `create_with_seed(base, seed, owner)`: `SHA-256(base ‖ seed ‖ owner)`.
#[must_use]
pub fn create_with_seed(base: &Address, seed: &[u8], owner: &Address) -> Address {
    let mut h = pqtlsn_crypto::sha2::Sha256::new();
    h.update(base);
    h.update(seed);
    h.update(owner);
    h.finalize()
}

/// The response buffer of `request` created by `submitter`, an account of `program`
/// ([`rq::buffer_seed`]).
#[must_use]
pub fn buffer(program: &Address, submitter: &Address, request: &Address) -> Address {
    create_with_seed(submitter, &rq::buffer_seed(request), program)
}

/// The token accounts a bonded request's `Commit` takes ([`rq::bond`] not zero): the submitter's
/// DREGG account the bond comes from, the request's escrow it goes to, and the mint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bond {
    pub prover_token: Address,
    pub escrow: Address,
    pub mint: Address,
}

impl Bond {
    /// The bond accounts of `submitter` for `request` of `program` under the DREGG `mint`: its
    /// associated Token-2022 account and the request's escrow.
    #[must_use]
    pub fn of(program: &Address, submitter: &Address, request: &Address, mint: &Address) -> Self {
        let escrow = soltx::find_program_address(&[pqtlsn_sol_wire::account::ESCROW_SEED, request], program).expect("an escrow address").0;
        Self { prover_token: soltx::associated_token(submitter, mint), escrow, mint: *mint }
    }
}

/// What a `Commit` opens the statement's release commitment with: the request's answer decides
/// which (`pqtlsn_sol_wire::account::request::ANSWER`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opening {
    /// A public request (a deferred statement, kind 2): the pad and the salt that open its pad
    /// commitment, posted; the program opens the response.
    Posted { pad: [u8; 32], salt: [u8; 32] },
    /// A sealed request (a sealed statement, kind 4): the pad sealed to the request's recipient
    /// (`crate::chain::seal_pad`), which the program stores and never reads. The pad itself is
    /// never posted.
    Sealed { sealed_pad: [u8; rq::SEALED_PAD_LEN] },
}

/// What a prover commits for one session.
#[derive(Clone, Copy, Debug)]
pub struct Commitment<'a> {
    pub program: Address,
    pub submitter: Address,
    pub request: Address,
    /// The serving seat: one of the request's seats ([`rq::SEATS`]), whose endorsement this is.
    pub seat: Address,
    /// The bytes of the session's statement: the 387 of a kind-2 statement (a public request) or
    /// a kind-4 one (a sealed request), the kinds the program commits (another is refused there,
    /// not here).
    pub statement: &'a [u8],
    /// The seat's endorsement ([`pqtlsn_sol_wire::release::ENDORSEMENT_LEN`] bytes), written at
    /// the buffer's offset 0.
    pub endorsement: &'a [u8],
    /// The response records as the wire carried them, concatenated, written from
    /// [`ix::WRITE_RECORDS`].
    pub records: &'a [u8],
    pub opening: Opening,
    /// The bond's accounts, for a request that takes one.
    pub bond: Option<Bond>,
}

/// The address of `seat`'s attestation record (`pqtlsn_sol_wire::attest::attestation`) under the
/// base program `program`, whether or not it exists.
#[must_use]
pub fn attestation_address(program: &Address, seat: &Address) -> Address {
    soltx::find_program_address(&[pqtlsn_sol_wire::attest::ATTEST_SEED, seat], program).expect("a bump among 256").0
}

impl Commitment<'_> {
    fn ix(&self, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program: self.program, accounts, data }
    }

    fn buffer(&self) -> Address {
        buffer(&self.program, &self.submitter, &self.request)
    }

    /// What the buffer holds past its head: the endorsement, then the records.
    #[must_use]
    pub fn body(&self) -> Vec<u8> {
        [self.endorsement, self.records].concat()
    }

    /// The system program's creation of the buffer, its head, the endorsement and the records'
    /// bytes, owned by the program, `rent` lamports from the submitter: a transfer and
    /// `AllocateWithSeed` (which assigns it too), not `CreateAccountWithSeed`, which refuses an
    /// address anyone sent lamports to first ([`ix::WRITE`]).
    #[must_use]
    pub fn create_buffer(&self, rent: u64) -> [Instruction; 2] {
        let buffer = self.buffer();
        let mut fund = 2u32.to_le_bytes().to_vec();
        fund.extend(rent.to_le_bytes());
        let seed = rq::buffer_seed(&self.request);
        let mut alloc = 9u32.to_le_bytes().to_vec();
        alloc.extend(self.submitter);
        alloc.extend((seed.len() as u64).to_le_bytes());
        alloc.extend(seed);
        alloc.extend(((rq::BUFFER_HEAD + self.endorsement.len() + self.records.len()) as u64).to_le_bytes());
        alloc.extend(self.program);
        [
            Instruction {
                program: soltx::SYSTEM,
                accounts: vec![AccountMeta::writable_signer(self.submitter), AccountMeta::writable(buffer)],
                data: fund,
            },
            Instruction {
                program: soltx::SYSTEM,
                accounts: vec![AccountMeta::writable(buffer), AccountMeta::readonly_signer(self.submitter)],
                data: alloc,
            },
        ]
    }

    /// `Commit`: `[submitter s, request w, seat w, attestation, buffer w]` and, bonded,
    /// `[prover_token w, escrow w, mint, token_program]`; the statement and the opening (the pad
    /// and salt, or the sealed pad); the program hashes the buffer's records itself (`R`). `attestation` is the seat's record address
    /// (`["attest", seat]`), which the program reads only for an attested seat.
    #[must_use]
    pub fn commit(&self) -> Instruction {
        let mut d = vec![0u8; 1 + self.statement.len() + rq::SEALED_PAD_LEN];
        let n = match &self.opening {
            Opening::Posted { pad, salt } => ix::commit(&mut d, self.statement, pad, salt),
            Opening::Sealed { sealed_pad } => ix::commit_sealed(&mut d, self.statement, sealed_pad),
        }
        .expect("sized for the statement");
        d.truncate(n);
        let mut a = vec![
            AccountMeta::readonly_signer(self.submitter),
            AccountMeta::writable(self.request),
            AccountMeta::writable(self.seat),
            AccountMeta::readonly(attestation_address(&self.program, &self.seat)),
            AccountMeta::writable(self.buffer()),
        ];
        if let Some(b) = &self.bond {
            a.extend([
                AccountMeta::writable(b.prover_token),
                AccountMeta::writable(b.escrow),
                AccountMeta::readonly(b.mint),
                AccountMeta::readonly(soltx::TOKEN_2022),
            ]);
        }
        self.ix(a, d)
    }

    /// `Write`: `[submitter s, request, buffer w]`, `bytes` at `offset` past the buffer's head.
    #[must_use]
    pub fn write(&self, offset: u32, bytes: &[u8]) -> Instruction {
        let mut d = vec![0u8; 5 + bytes.len()];
        let n = ix::write(&mut d, offset, bytes).expect("sized");
        d.truncate(n);
        let a = vec![AccountMeta::readonly_signer(self.submitter), AccountMeta::readonly(self.request), AccountMeta::writable(self.buffer())];
        self.ix(a, d)
    }

    /// `CloseBuffer` by its maker: `[request w, buffer w, submitter s w]`, a buffer no `Commit`
    /// took (an earlier upload of another session), its rent back to the submitter.
    #[must_use]
    pub fn close_buffer(&self) -> Instruction {
        let a = vec![AccountMeta::writable(self.request), AccountMeta::writable(self.buffer()), AccountMeta::writable_signer(self.submitter)];
        self.ix(a, vec![ix::CLOSE_BUFFER])
    }
}

/// The transactions that put commitment `c` on-chain, in stages: the transactions of one stage
/// are independent, and a stage goes out once the one before it has landed. `create`: the buffer
/// is still to be created (its rent `rent`). `fits` says whether one transaction carries a list of
/// instructions. Every stage is a wait for the cluster, so the plan has as few as `fits` allows:
/// everything in one transaction when it fits; otherwise the creation with the first bytes of the
/// buffer (the endorsement first), the writes of the middle together, and the last bytes with
/// `Commit`, which takes the buffer only whole.
#[must_use]
pub fn upload(c: &Commitment<'_>, create: bool, rent: u64, fits: impl Fn(&[Instruction]) -> bool) -> Vec<Vec<Vec<Instruction>>> {
    let buf = c.body();
    let head: Vec<Instruction> = if create { c.create_buffer(rent).to_vec() } else { Vec::new() };
    let commit = [c.commit()];
    let tx = |before: &[Instruction], offset: usize, n: usize, after: &[Instruction]| {
        let mut v = before.to_vec();
        if n > 0 {
            v.push(c.write(offset as u32, &buf[offset..offset + n]));
        }
        v.extend_from_slice(after);
        v
    };
    // The most bytes from `offset` one transaction carries between `before` and `after` (its
    // size depends on the write's length only).
    let room = |before: &[Instruction], offset: usize, after: &[Instruction]| {
        let (mut lo, mut hi) = (0, buf.len() - offset);
        if fits(&tx(before, offset, hi, after)) {
            return hi;
        }
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if fits(&tx(before, offset, mid, after)) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo
    };
    if room(&head, 0, &commit) == buf.len() {
        return vec![vec![tx(&head, 0, buf.len(), &commit)]];
    }
    let mut stages = Vec::new();
    let first = if head.is_empty() { 0 } else { room(&head, 0, &[]) };
    if !head.is_empty() {
        stages.push(vec![tx(&head, 0, first, &[])]);
    }
    // The last bytes go with `Commit`; the middle in writes as large as fit alone.
    let last = room(&[], first, &commit);
    let last_at = buf.len() - last;
    let alone = room(&[], first, &[]).max(1);
    let middle: Vec<_> = (first..last_at).step_by(alone).map(|at| tx(&[], at, alone.min(last_at - at), &[])).collect();
    if !middle.is_empty() {
        stages.push(middle);
    }
    stages.push(vec![tx(&[], last_at, last, &commit)]);
    stages
}

/// The prover's [`Committer`] that sends its own transactions: as the submitter `submitter`
/// (paying), through `chain` (the prover's view: its endpoints and commitment), legacy or v1
/// transactions, waiting at most `timeout` for each and for the whole. Decided from the chain, so
/// that a pass whose answers were lost is finished by the next: a request that holds this
/// commitment is done, a buffer already made at the right size is not made again, and one made by
/// an earlier session (another size) is closed first.
pub struct TxCommitter {
    pub chain: Arc<RpcChain>,
    pub submitter: Keypair,
    /// v1 transactions (SIMD-0385); legacy otherwise.
    pub v1: bool,
    /// Micro-lamports per compute unit every transaction offers (`SetComputeUnitPrice` in a legacy
    /// one, [`soltx::V1Config::priced_for`] in a v1 one), on the units [`upload_limit`] asks.
    pub priority: u64,
    pub timeout: Duration,
    /// The DREGG mint the program pins: a bonded request's bond is paid from the submitter's
    /// associated account for it ([`Bond::of`]).
    pub mint: Address,
}

/// Compute units the `Commit` instruction is given: the worst case measured (65,540 bytes of
/// records hashed, the endorsement's Jorts signature verified, the bond transferred: 104,883 CU
/// in LiteSVM, `sol/program/tests/attribution.rs`), and a seventh more.
pub const COMMIT_CU: u32 = 120_000;
/// Compute units a `Write` is given: 1,055-1,505 measured for legacy writes, about 2,300 for
/// the largest v1 one.
pub const WRITE_CU: u32 = 3_000;
/// Compute units a `CloseBuffer` is given: 2,152-2,163 measured.
pub const CLOSE_BUFFER_CU: u32 = 3_000;
/// Compute units a system program instruction (the buffer's funding and allocation) costs.
pub const SYSTEM_CU: u32 = 150;

/// The compute units one transaction of an upload asks ([`TxCommitter`], and its priority fee is
/// paid on them): the sum of each instruction's budget above. A constant budget rather than a
/// simulation: an upload's transactions are a closed set of four instructions whose cost hardly
/// moves (the `Commit`'s Keccak grows with the records, its bound is the largest buffer), its
/// waves go out in parallel against the seat's commit-by slot, where a simulation's round trip
/// would come off the window. The client's LiteSVM tests send every upload at these limits
/// (`sol/client/tests/e2e.rs`), so a program that outgrows one fails there. Any other
/// instruction, which an upload never carries, is given the most a transaction may ask.
#[must_use]
pub fn upload_limit(program: &Address, ixs: &[Instruction]) -> u32 {
    ixs.iter()
        .map(|i| match (i.program == *program, i.data.first()) {
            (true, Some(&ix::WRITE)) => WRITE_CU,
            (true, Some(&ix::COMMIT)) => COMMIT_CU,
            (true, Some(&ix::CLOSE_BUFFER)) => CLOSE_BUFFER_CU,
            _ if i.program == soltx::SYSTEM => SYSTEM_CU,
            _ => soltx::CU_MAX,
        })
        .fold(0u32, u32::saturating_add)
        .min(soltx::CU_MAX)
}

impl TxCommitter {
    fn signed(&self, ixs: &[Instruction], blockhash: &[u8; 32]) -> soltx::TxResult<soltx::Signed> {
        let limit = upload_limit(&self.chain.cluster.program_id, ixs);
        if self.v1 {
            soltx::v1_with(ixs, &[&self.submitter], blockhash, &soltx::V1Config::priced_for(limit, self.priority))
        } else {
            let mut all = ixs.to_vec();
            all.extend(soltx::compute_budget(limit, self.priority));
            soltx::legacy(&all, &[&self.submitter], blockhash)
        }
    }

    /// Send the transactions of one stage, [`TOGETHER`] at a time.
    fn send(&self, stage: &[Vec<Instruction>]) -> std::result::Result<(), Pass> {
        for wave in stage.chunks(TOGETHER) {
            let blockhash = self.chain.latest_blockhash().map_err(pass_error)?;
            let txs = wave.iter().map(|ixs| self.signed(ixs, &blockhash)).collect::<soltx::TxResult<Vec<_>>>().map_err(pass_error)?;
            std::thread::scope(|s| {
                let sent: Vec<_> = txs.iter().map(|tx| s.spawn(move || self.chain.submit(tx, self.timeout))).collect();
                sent.into_iter().map(|h| h.join().unwrap_or(Err(TxError::Build("a sending thread panicked")))).collect::<soltx::TxResult<Vec<()>>>()
            })
            .map_err(pass_error)?;
        }
        Ok(())
    }
}

/// Transactions of one stage in flight at once: each polls for its own confirmation, and a
/// public endpoint limits a client's request rate.
pub const TOGETHER: usize = 8;

/// Slots one wave of an upload takes before the next wave goes out: the blockhash read, the
/// wave's landing and its confirmation poll ([`pqtlsn_sol_wire::timing::WAVE_MS`]) and its
/// finalization at the mainnet profile's `finalized` commitment
/// ([`pqtlsn_sol_wire::timing::FINALITY_SLOTS`] after it lands): `FINALITY_SLOTS +
/// lasting(WAVE_MS)`, 54.
pub const WAVE_SLOTS: u64 = 54;

/// Slots the last wave, the one carrying `Commit`, takes to land: only its landing counts against
/// the commit-by slot. One [`soltx::RESEND_EVERY`] ([`pqtlsn_sol_wire::timing::RESEND_MS`]) at the
/// fastest slot: `lasting(RESEND_MS)`, 54.
pub const LAND_SLOTS: u64 = 54;

/// The waves the prover's upload of `records_len` bytes of response records goes out in, one after
/// another: the stages [`upload`] plans for the largest legacy transactions [`TxCommitter`] sends
/// (bonded, priced, the buffer created first), each stage [`TOGETHER`] transactions at a time.
#[must_use]
pub fn upload_waves(records_len: usize) -> u64 {
    let payer = Keypair::from_seed(&[1; 32]);
    let statement = [0u8; pqtlsn_wire::statement::SHARED_LEN];
    let endorsement = [0u8; pqtlsn_sol_wire::release::ENDORSEMENT_LEN];
    let records = vec![0u8; records_len];
    let c = Commitment {
        program: [2; 32],
        submitter: payer.address(),
        request: [3; 32],
        seat: [4; 32],
        statement: &statement,
        endorsement: &endorsement,
        records: &records,
        opening: Opening::Posted { pad: [0; 32], salt: [0; 32] },
        bond: Some(Bond { prover_token: [5; 32], escrow: [6; 32], mint: [7; 32] }),
    };
    let fits = |ixs: &[Instruction]| {
        let mut all = ixs.to_vec();
        all.extend(soltx::compute_budget(soltx::CU_MAX, 1));
        soltx::legacy(&all, &[&payer], &[0; 32]).is_ok()
    };
    upload(&c, true, u64::MAX, fits).iter().map(|stage| stage.len().div_ceil(TOGETHER) as u64).sum()
}

/// Slots the prover's upload of `records_len` bytes of response records needs to land its
/// `Commit`: every wave but the last landed and finalized ([`WAVE_SLOTS`]), the last landed
/// ([`LAND_SLOTS`]), and that twice over, the margin under load (each wave sent again once). One
/// small record goes in two legacy waves (the buffer's creation with the endorsement, then the
/// records with `Commit`): 216 slots; the most a `Commit` takes (`MAX_COMMITTED`, 14 waves):
/// 1,512.
#[must_use]
pub fn slots_for_upload(records_len: usize) -> u64 {
    2 * (upload_waves(records_len).saturating_sub(1) * WAVE_SLOTS + LAND_SLOTS)
}

/// The fewest slots one stage of an upload takes: a stage goes out once every transaction of the
/// one before it is confirmed, a few slots after it lands. An upload of `n` stages is not started
/// unless `n` such stages fit before the seat's commit-by slot ([`lands_before`]).
pub const STAGE_SLOTS: u64 = 4;

/// Why one pass at a commitment failed: for good (the program refused a transaction, or another
/// session committed the request), or worth another pass from what the chain then holds.
enum Pass {
    Final(MpcError),
    Again(MpcError),
}

/// A landed transaction that failed is final; anything else (a refused send or preflight, which
/// may have met a state an earlier transaction of the upload had not yet reached at its
/// commitment; no answer; no landing in time) is worth another pass. Either way the RPC's own
/// words ride along ([`TxError::into_mpc`]): the prover reports the code, the message, the program's
/// error and its log line, not only that a transaction did not land.
fn pass_error(e: TxError) -> Pass {
    match e {
        TxError::Failed(_) => Pass::Final(e.into_mpc("the program refused a commitment transaction")),
        _ => Pass::Again(e.into_mpc("a commitment transaction did not land")),
    }
}

impl TxCommitter {
    /// One pass from what the chain holds now: nothing if the request holds this commitment;
    /// refused for good if it holds another, is no longer open or is another instance or attempt,
    /// or if the upload cannot land before the seat's commit-by slot (nothing is sent then); else
    /// the upload, closing first a buffer of another size or one an earlier attempt took.
    fn pass(&self, s: &Submission<'_>, records: &[u8], e: &Endorsement) -> std::result::Result<(), Pass> {
        let me = self.submitter.address();
        // The slot first: an account read after it that is not committed was not committed then.
        let slot = self.chain.slot().map_err(Pass::Again)?;
        let d = self.chain.account(&s.request).map_err(Pass::Again)?.ok_or(Pass::Final(MpcError::Refused("the request account is gone")))?;
        let reg = crate::chain::Registration::read(&d).ok_or(Pass::Final(MpcError::Refused("not a request account")))?;
        if reg.instance != e.instance {
            return Err(Pass::Final(MpcError::Refused("the request at the address is another instance than the one endorsed")));
        }
        if reg.attempt != e.attempt {
            return Err(Pass::Final(MpcError::Refused("the request was reopened: the endorsement is for an earlier attempt")));
        }
        if reg.committed() {
            return if reg.submitter == me && holds(&reg, e) { Ok(()) } else { Err(Pass::Final(MpcError::Refused(OTHER_COMMITMENT))) };
        }
        if reg.state != rq::OPEN {
            return Err(Pass::Final(MpcError::Refused("the request is no longer open")));
        }
        let program = self.chain.cluster.program_id;
        let bond = (rq::bond(&d).unwrap_or(0) != 0).then(|| Bond::of(&program, &me, &s.request, &self.mint));
        let c = Commitment {
            program,
            submitter: me,
            request: s.request,
            seat: s.seat,
            statement: s.statement,
            endorsement: s.endorsement,
            records,
            opening: s.opening,
            bond,
        };
        let len = rq::BUFFER_HEAD + s.endorsement.len() + records.len();
        let create = match self.chain.account(&c.buffer()).map_err(Pass::Again)? {
            // This upload's own buffer from an earlier pass: still writable (its head is zero).
            Some(b) if b.len() == len && b.get(..rq::BUFFER_HEAD) == Some(&[0; rq::BUFFER_HEAD][..]) => false,
            // An upload of an earlier session of this submitter for the request (another size),
            // or the buffer of an attempt `Reopen` let go (its head names the request, so `Write`
            // refuses it): closed, then this one is made.
            Some(_) => {
                self.send(&[vec![c.close_buffer()]])?;
                return Err(Pass::Again(MpcError::Refused("an earlier buffer was closed")));
            }
            None => true,
        };
        let rent = if create { self.chain.rent_exempt(len).map_err(pass_error)? } else { 0 };
        let plan = upload(&c, create, rent, |ixs| self.signed(ixs, &[0; 32]).is_ok());
        if !lands_before(slot, STAGE_SLOTS * plan.len() as u64, e.commit_by) {
            return Err(Pass::Final(MpcError::Refused("the upload cannot land before the seat's commit-by slot")));
        }
        for stage in plan {
            self.send(&stage)?;
        }
        Ok(())
    }
}

impl Committer for TxCommitter {
    /// Sends what [`upload`] plans, decided from the chain: a pass whose answers were lost (a
    /// transaction landed, its reply did not) is finished by the next, until `timeout` or until the
    /// rest of the upload cannot land before the seat's commit-by slot; a transaction the program
    /// refused, or another session's commitment, ends it. Returns once this prover's view shows
    /// this commitment.
    fn commit(&self, s: &Submission<'_>) -> Result<()> {
        let records = s.records.concat();
        if pqtlsn_wire::records::buffer_commitment(&pqtlsn_crypto::keccak::Keccak256, &[&records]) != s.endorsed.resp_commit {
            return Err(MpcError::Malformed("records other than the response commitment's"));
        }
        let e = s.endorsed;
        let start = Instant::now();
        loop {
            match self.pass(s, &records, &e) {
                Ok(()) => break,
                // A refused `Commit` most often lost the race: say so when the request shows it.
                Err(Pass::Final(err)) => {
                    let other = self
                        .chain
                        .account(&s.request)
                        .ok()
                        .flatten()
                        .as_deref()
                        .and_then(crate::chain::Registration::read)
                        .is_some_and(|r| r.committed());
                    return Err(if other { MpcError::Refused(OTHER_COMMITMENT) } else { err });
                }
                Err(Pass::Again(err)) if start.elapsed() >= self.timeout => return Err(err),
                Err(Pass::Again(_)) => sleep(Duration::from_secs(2)),
            }
        }
        wait_committed(&*self.chain, &e, Duration::from_millis(500)).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqtlsn_wire::statement::SHARED_LEN as STATEMENT_LEN;

    /// The seat's and the prover's slot counts are their wall-clock needs at the fastest slot
    /// (`pqtlsn_sol_wire::timing`), and the needs named after this crate's own timers are those
    /// timers: a constant or a timer moved without the other fails here.
    #[test]
    fn the_upload_and_commit_slot_counts_are_their_times_at_the_fastest_slot() {
        use crate::chain::{commit_window, COMMIT_BASE};
        use pqtlsn_sol_wire::timing::{lasting, ENDORSED_READS_MS, FINALITY_SLOTS, RELEASE_MS, RESEND_MS, WAVE_MS};
        assert_eq!(COMMIT_BASE, FINALITY_SLOTS + lasting(ENDORSED_READS_MS));
        assert_eq!(WAVE_SLOTS, FINALITY_SLOTS + lasting(WAVE_MS));
        assert_eq!(LAND_SLOTS, lasting(RESEND_MS));
        assert_eq!(soltx::RESEND_EVERY.as_millis(), u128::from(RESEND_MS));
        assert_eq!(2 * soltx::SUBMIT_TIMEOUT.as_millis(), u128::from(RELEASE_MS), "the release window holds two of the seat's sends");
        assert_eq!(commit_window(rq::MAX_COMMITTED as usize), rq::MAX_COMMIT_WINDOW_SLOTS);
        // A posted release is posted again only after the finalized lag could have shown it.
        assert!(crate::chain::REPOST_AFTER.as_millis() >= u128::from(pqtlsn_sol_wire::timing::at_most_ms(FINALITY_SLOTS)));
    }

    /// The prover's message for a commitment transaction the RPC refused names what the RPC said
    /// (the code, the message, the program's error and its log line), and a landed failure does
    /// too, final; never only that the transaction did not land.
    #[test]
    fn a_refused_commitment_transaction_says_what_the_rpc_said() {
        let reply: serde_json::Value = serde_json::from_str(soltx::tests::PREFLIGHT_REFUSAL).unwrap();
        let refused = soltx::refusal("127.0.0.1:8899", "sendTransaction", &reply["error"]).unwrap();
        let Pass::Again(e) = pass_error(TxError::Rpc(Box::new(refused.clone()))) else { panic!("a refused send is worth another pass") };
        let shown = e.to_string();
        for part in
            ["127.0.0.1:8899 sendTransaction: JSON-RPC -32002", "the program's error 27", "its log: commit: the seat's commit-by slot has passed"]
        {
            assert!(shown.contains(part), "{part:?} in {shown}");
        }
        assert_eq!(e, MpcError::Rpc { what: "a commitment transaction did not land", refusal: Box::new(refused.clone()) });
        let Pass::Final(e) = pass_error(TxError::Failed(Box::new(refused.clone()))) else { panic!("a landed failure is final") };
        assert_eq!(e, MpcError::Rpc { what: "the program refused a commitment transaction", refusal: Box::new(refused) });
        let Pass::Again(e) = pass_error(TxError::Timeout("x".into())) else { panic!("no landing in time is worth another pass") };
        assert_eq!(e, MpcError::Refused("a commitment transaction did not land"));
    }

    /// Audit #16: a v1 commitment offers the profile's priority fee as a legacy one does, priced
    /// as `pqtlsn-sol`'s own sends are.
    #[test]
    fn a_v1_commitment_carries_the_priority_fee() {
        let chain = Arc::new(RpcChain::new(crate::chain::Cluster::default(), &["127.0.0.1:1"], crate::chain::Commitment::Finalized).unwrap());
        let c = |priority| TxCommitter {
            chain: chain.clone(),
            submitter: Keypair::from_seed(&[7; 32]),
            v1: true,
            priority,
            timeout: Duration::from_secs(1),
            mint: [8; 32],
        };
        let program = chain.cluster.program_id;
        let bh = [3; 32];
        // The last write with the `Commit`: priced on the two budgets, v1 or legacy, and nothing
        // offered without a fee.
        let last = [
            Instruction { program, accounts: vec![], data: vec![ix::WRITE, 0, 0, 0, 0, 7] },
            Instruction { program, accounts: vec![], data: vec![ix::COMMIT] },
        ];
        assert_eq!(upload_limit(&program, &last), WRITE_CU + COMMIT_CU);
        let want = soltx::v1_with(&last, &[&c(0).submitter], &bh, &soltx::V1Config::priced_for(WRITE_CU + COMMIT_CU, 2_000)).unwrap();
        assert_eq!(c(2_000).signed(&last, &bh).unwrap().bytes, want.bytes);
        assert_eq!(soltx::V1Config::priced_for(WRITE_CU + COMMIT_CU, 2_000).priority_fee, Some(246));
        let unpriced = soltx::v1_with(&last, &[&c(0).submitter], &bh, &soltx::V1Config::priced_for(WRITE_CU + COMMIT_CU, 0)).unwrap();
        assert_eq!(c(0).signed(&last, &bh).unwrap().bytes, unpriced.bytes, "no fee: none offered");
        assert_ne!(want.bytes, unpriced.bytes);
        let legacy = TxCommitter { v1: false, ..c(2_000) };
        let mut all = last.to_vec();
        all.extend(soltx::compute_budget(WRITE_CU + COMMIT_CU, 2_000));
        assert_eq!(legacy.signed(&last, &bh).unwrap().bytes, soltx::legacy(&all, &[&legacy.submitter], &bh).unwrap().bytes);
        // The buffer's creation with the first write; another program's instruction with the
        // `Commit`'s tag is not the program's `Commit`.
        let create = [
            Instruction { program: soltx::SYSTEM, accounts: vec![], data: vec![2] },
            Instruction { program: soltx::SYSTEM, accounts: vec![], data: vec![9] },
            last[0].clone(),
        ];
        assert_eq!(upload_limit(&program, &create), 2 * SYSTEM_CU + WRITE_CU);
        let elsewhere = [Instruction { program: [9; 32], ..last[1].clone() }];
        assert_eq!(upload_limit(&program, &elsewhere), soltx::CU_MAX);
    }

    /// Round 3: the window a seat signs grows with the records it endorses. A one-record response
    /// is two waves and gets 168 slots (the round-2 flat window was 750); the largest commitment (the
    /// largest byte limit and the record that crosses it, `MAX_COMMITTED`) gets the program's
    /// `MAX_COMMIT_WINDOW_SLOTS`, which its statement skew is sized
    /// from. The waves counted are those of the plan the prover's own sender makes for records of
    /// that size (legacy, priced, bonded, the buffer created first), so a change in what the
    /// sender puts in a transaction moves the window with it, and fails here until the program's
    /// constant follows.
    #[test]
    fn the_commit_window_is_sized_to_the_upload() {
        use crate::chain::{commit_window, COMMIT_BASE};
        let chain = Arc::new(RpcChain::new(crate::chain::Cluster::default(), &["127.0.0.1:1"], crate::chain::Commitment::Finalized).unwrap());
        let sender = TxCommitter {
            chain,
            submitter: Keypair::from_seed(&[7; 32]),
            v1: false,
            priority: 5_000,
            timeout: Duration::from_secs(1),
            mint: [8; 32],
        };
        let statement = [7u8; STATEMENT_LEN];
        let endorsement = [0xe0u8; pqtlsn_sol_wire::release::ENDORSEMENT_LEN];
        let mut last = 0;
        for len in [22, 900, 1_500, 5_000, 20_000, 40_000, rq::MAX_BUFFER as usize, rq::MAX_COMMITTED as usize] {
            let records = vec![0x5a; len];
            let c = Commitment {
                program: [2; 32],
                submitter: sender.submitter.address(),
                request: [3; 32],
                seat: [4; 32],
                statement: &statement,
                endorsement: &endorsement,
                records: &records,
                opening: Opening::Posted { pad: [5; 32], salt: [6; 32] },
                bond: Some(Bond::of(&[2; 32], &sender.submitter.address(), &[3; 32], &[8; 32])),
            };
            let plan = upload(&c, true, 2_000_000, |ixs| sender.signed(ixs, &[0; 32]).is_ok());
            let waves: u64 = plan.iter().map(|s| s.len().div_ceil(TOGETHER) as u64).sum();
            assert_eq!(upload_waves(len), waves, "{len} bytes");
            let window = commit_window(len);
            assert!(window >= last, "{len} bytes: never shorter for more bytes");
            last = window;
        }
        // Legacy: the 1,028-byte endorsement and the `Commit` (a 387-byte statement since
        // `pqtlsn/statement` v2 carries `cats_commit`) never fit one transaction beside the buffer's
        // creation or each other, so even one small record is three waves.
        assert_eq!((upload_waves(22), commit_window(22)), (3, COMMIT_BASE + 3 * (WAVE_SLOTS + LAND_SLOTS)));
        assert_eq!(commit_window(22), 399);
        assert_eq!((upload_waves(rq::MAX_COMMITTED as usize), commit_window(rq::MAX_COMMITTED as usize)), (14, rq::MAX_COMMIT_WINDOW_SLOTS));
    }

    /// The writes of a plan, `(offset, length)`, in order, and whether every transaction fits.
    fn writes(stages: &[Vec<Vec<Instruction>>]) -> Vec<(u32, usize)> {
        stages
            .iter()
            .flatten()
            .flatten()
            .filter(|i| i.data.first() == Some(&ix::WRITE))
            .map(|i| (u32::from_le_bytes(i.data[1..5].try_into().unwrap()), i.data.len() - 5))
            .collect()
    }

    /// An upload writes every byte of the buffer (the endorsement at offset 0, the records from
    /// `WRITE_RECORDS`) exactly once, each transaction fits, the buffer's creation is first and
    /// the one `Commit` last, after every write; a small response is one transaction, a large one
    /// as few stages as fit (three), legacy or v1, bonded or not.
    #[test]
    fn an_upload_writes_the_buffer_once_then_commits_in_transactions_that_fit() {
        let kp = Keypair::from_seed(&[1; 32]);
        let statement = [7u8; STATEMENT_LEN];
        let endorsement = [0xe0u8; pqtlsn_sol_wire::release::ENDORSEMENT_LEN];
        let bond = Bond::of(&[2; 32], &kp.address(), &[3; 32], &[9; 32]);
        for (len, v1, bonded, stages_want) in [
            (20, false, false, 2),
            (1_500, true, false, 1),
            (1_500, true, true, 1),
            (2_500, true, false, 2),
            (20_000, false, true, 3),
            (65_000, true, false, 3),
        ] {
            let records: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let c = Commitment {
                program: [2; 32],
                submitter: kp.address(),
                request: [3; 32],
                seat: [4; 32],
                statement: &statement,
                endorsement: &endorsement,
                records: &records,
                opening: Opening::Posted { pad: [5; 32], salt: [6; 32] },
                bond: bonded.then_some(bond),
            };
            let body = c.body();
            assert_eq!(&body[ix::WRITE_RECORDS as usize..], &records[..], "the records from WRITE_RECORDS");
            let fits = |ixs: &[Instruction]| {
                if v1 {
                    soltx::v1(ixs, &[&kp], &[0; 32]).is_ok()
                } else {
                    let mut all = soltx::compute_budget(soltx::CU_MAX, 0).to_vec();
                    all.extend_from_slice(ixs);
                    soltx::legacy(&all, &[&kp], &[0; 32]).is_ok()
                }
            };
            for create in [true, false] {
                let plan = upload(&c, create, 1_000, fits);
                let what = format!("{len} v1 {v1} bonded {bonded} create {create}");
                assert!(plan.iter().flatten().all(|t| fits(t)), "{what}");
                let mut at = 0;
                for (o, n) in writes(&plan) {
                    assert_eq!(o as usize, at, "{what}: in order, no gap or overlap");
                    let w = plan.iter().flatten().flatten().find(|i| i.data.first() == Some(&ix::WRITE) && i.data[1..5] == o.to_le_bytes()).unwrap();
                    assert_eq!(&body[at..at + n], &w.data[5..]);
                    at += n;
                }
                assert_eq!(at, body.len(), "{what}: every byte");
                let all: Vec<&Instruction> = plan.iter().flatten().flatten().collect();
                let last = all.last().unwrap();
                assert_eq!(last.data[0], ix::COMMIT, "{what}: Commit last");
                assert_eq!(all.iter().filter(|i| i.program == [2; 32] && i.data[0] == ix::COMMIT).count(), 1, "{what}: one Commit");
                assert_eq!(&last.data[1..1 + STATEMENT_LEN], &statement[..]);
                assert_eq!(last.accounts.len(), if bonded { 9 } else { 5 }, "{what}");
                assert!(last.accounts[2].writable && last.accounts[2].address == [4; 32], "{what}: the seat, writable (its leaf is marked)");
                assert_eq!(last.accounts[3].address, attestation_address(&[2; 32], &[4; 32]), "{what}: the seat's attestation record");
                if bonded {
                    assert_eq!(last.accounts[5].address, bond.prover_token);
                    assert_eq!(last.accounts[8].address, soltx::TOKEN_2022);
                }
                // Commit goes in the last stage, after every write of earlier stages landed.
                assert!(plan.last().unwrap().len() == 1 && plan.last().unwrap()[0].last().unwrap().data[0] == ix::COMMIT, "{what}");
                if create {
                    assert_eq!((all[0].program, all[1].program), (soltx::SYSTEM, soltx::SYSTEM), "{what}: the buffer first");
                    assert_eq!(plan.len(), stages_want, "{what}");
                }
            }
        }
        // The buffer address is `create_with_seed(submitter, buffer_seed(request), program)`.
        let b = buffer(&[2; 32], &kp.address(), &[3; 32]);
        let mut h = pqtlsn_crypto::sha2::Sha256::new();
        h.update(&kp.address());
        h.update(&rq::buffer_seed(&[3; 32]));
        h.update(&[2; 32]);
        assert_eq!(b, h.finalize());
    }
}
