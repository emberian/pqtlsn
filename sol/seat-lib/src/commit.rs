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

/// What a prover commits for one session.
#[derive(Clone, Copy, Debug)]
pub struct Commitment<'a> {
    pub program: Address,
    pub submitter: Address,
    pub request: Address,
    /// The serving seat: one of the request's seats ([`rq::SEATS`]), whose endorsement this is.
    pub seat: Address,
    /// The bytes of the session's statement: the 355 of a kind-2 statement, the one kind the
    /// program commits (another is refused there, not here).
    pub statement: &'a [u8],
    /// The seat's endorsement ([`pqtlsn_sol_wire::release::ENDORSEMENT_LEN`] bytes), written at
    /// the buffer's offset 0.
    pub endorsement: &'a [u8],
    /// The response records as the wire carried them, concatenated, written from
    /// [`ix::WRITE_RECORDS`].
    pub records: &'a [u8],
    pub pad: [u8; 32],
    pub salt: [u8; 32],
    /// The bond's accounts, for a request that takes one.
    pub bond: Option<Bond>,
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

    /// `Commit`: `[submitter s, request w, seat w, buffer w]` and, bonded, `[prover_token w,
    /// escrow w, mint, token_program]`; the statement, the pad and salt and `Keccak-256` of the
    /// records.
    #[must_use]
    pub fn commit(&self) -> Instruction {
        let r = pqtlsn_wire::records::buffer_commitment(&pqtlsn_crypto::keccak::Keccak256, &[self.records]);
        let mut d = vec![0u8; 1 + self.statement.len() + 96];
        let n = ix::commit(&mut d, self.statement, &self.pad, &self.salt, &r).expect("sized for the statement");
        d.truncate(n);
        let mut a = vec![
            AccountMeta::readonly_signer(self.submitter),
            AccountMeta::writable(self.request),
            AccountMeta::writable(self.seat),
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
    /// one, [`soltx::V1Config::priced`] in a v1 one).
    pub priority: u64,
    pub timeout: Duration,
    /// The DREGG mint the program pins: a bonded request's bond is paid from the submitter's
    /// associated account for it ([`Bond::of`]).
    pub mint: Address,
}

/// Compute units a transaction carrying the `Commit` asks: the worst case measured (65,540 bytes
/// of records hashed, the endorsement verified, the bond transferred: 104,412 CU in LiteSVM) with
/// room for the writes beside it. Its priority fee is paid on this, not on the 1.4M others ask.
pub const COMMIT_CU: u32 = 200_000;

impl TxCommitter {
    fn signed(&self, ixs: &[Instruction], blockhash: &[u8; 32]) -> soltx::TxResult<soltx::Signed> {
        let program = self.chain.cluster.program_id;
        let limit = if ixs.iter().any(|i| i.program == program && i.data.first() == Some(&ix::COMMIT)) { COMMIT_CU } else { soltx::CU_LIMIT };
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
/// wave's landing and its finalization at the mainnet profile's `finalized` commitment
/// ([`crate::chain::FINALITY_SLOTS`] after it lands), polled every half second.
pub const WAVE_SLOTS: u64 = crate::chain::FINALITY_SLOTS + 8;

/// Slots the last wave, the one carrying `Commit`, takes to land: only its landing counts against
/// the commit-by slot. One [`soltx::RESEND_EVERY`] (8 s) at 400 ms a slot.
pub const LAND_SLOTS: u64 = 20;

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
        pad: [0; 32],
        salt: [0; 32],
        bond: Some(Bond { prover_token: [5; 32], escrow: [6; 32], mint: [7; 32] }),
    };
    let fits = |ixs: &[Instruction]| {
        let mut all = ixs.to_vec();
        all.extend(soltx::compute_budget(soltx::CU_LIMIT, 1));
        soltx::legacy(&all, &[&payer], &[0; 32]).is_ok()
    };
    upload(&c, true, u64::MAX, fits).iter().map(|stage| stage.len().div_ceil(TOGETHER) as u64).sum()
}

/// Slots the prover's upload of `records_len` bytes of response records needs to land its
/// `Commit`: every wave but the last landed and finalized ([`WAVE_SLOTS`]), the last landed
/// ([`LAND_SLOTS`]), and that twice over, the margin under load (each wave sent again once). One
/// small record goes in two legacy waves (the buffer's creation with the endorsement, then the
/// records with `Commit`): 120 slots; the largest buffer (66,580 bytes, 11 waves): 840.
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

fn pass_error(e: TxError) -> Pass {
    match e {
        TxError::Failed(_) => Pass::Final(MpcError::Refused("the program refused a commitment transaction")),
        TxError::Chain(e) => Pass::Again(e),
        _ => Pass::Again(MpcError::Refused("a commitment transaction did not land")),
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
            pad: s.pad,
            salt: s.salt,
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
        let ixs = [Instruction { program: [9; 32], accounts: vec![], data: vec![1] }];
        let bh = [3; 32];
        let priced = soltx::v1_with(&ixs, &[&c(0).submitter], &bh, &soltx::V1Config::priced(2_000)).unwrap();
        assert_eq!(c(2_000).signed(&ixs, &bh).unwrap().bytes, priced.bytes);
        assert_eq!(c(0).signed(&ixs, &bh).unwrap().bytes, soltx::v1(&ixs, &[&c(0).submitter], &bh).unwrap().bytes, "no fee: none offered");
        assert_ne!(priced.bytes, soltx::v1(&ixs, &[&c(0).submitter], &bh).unwrap().bytes);
        assert_eq!(soltx::V1Config::priced(2_000).priority_fee, Some((2_000 * u64::from(soltx::CU_LIMIT)).div_ceil(1_000_000)));
        // A transaction carrying the program's `Commit` asks `COMMIT_CU`, and is priced on it, v1
        // or legacy; one carrying another program's instruction with the same tag does not.
        let commit = [Instruction { program: chain.cluster.program_id, accounts: vec![], data: vec![ix::COMMIT] }];
        let want = soltx::v1_with(&commit, &[&c(0).submitter], &bh, &soltx::V1Config::priced_for(COMMIT_CU, 2_000)).unwrap();
        assert_eq!(c(2_000).signed(&commit, &bh).unwrap().bytes, want.bytes);
        assert_eq!(soltx::V1Config::priced_for(COMMIT_CU, 2_000).priority_fee, Some(400));
        let legacy = TxCommitter { v1: false, ..c(2_000) };
        let mut all = commit.to_vec();
        all.extend(soltx::compute_budget(COMMIT_CU, 2_000));
        assert_eq!(legacy.signed(&commit, &bh).unwrap().bytes, soltx::legacy(&all, &[&legacy.submitter], &bh).unwrap().bytes);
        let elsewhere = [Instruction { program: [9; 32], ..commit[0].clone() }];
        let mut all = elsewhere.to_vec();
        all.extend(soltx::compute_budget(soltx::CU_LIMIT, 2_000));
        assert_eq!(legacy.signed(&elsewhere, &bh).unwrap().bytes, soltx::legacy(&all, &[&legacy.submitter], &bh).unwrap().bytes);
    }

    /// Round 3: the window a seat signs grows with the records it endorses. A one-record response
    /// is two waves and gets 168 slots (the round-2 flat window was 750); the largest buffer is 11
    /// waves and gets the program's `MAX_COMMIT_WINDOW_SLOTS`, which its statement skew is sized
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
        for len in [22, 900, 1_500, 5_000, 20_000, 40_000, rq::MAX_BUFFER as usize] {
            let records = vec![0x5a; len];
            let c = Commitment {
                program: [2; 32],
                submitter: sender.submitter.address(),
                request: [3; 32],
                seat: [4; 32],
                statement: &statement,
                endorsement: &endorsement,
                records: &records,
                pad: [5; 32],
                salt: [6; 32],
                bond: Some(Bond::of(&[2; 32], &sender.submitter.address(), &[3; 32], &[8; 32])),
            };
            let plan = upload(&c, true, 2_000_000, |ixs| sender.signed(ixs, &[0; 32]).is_ok());
            let waves: u64 = plan.iter().map(|s| s.len().div_ceil(TOGETHER) as u64).sum();
            assert_eq!(upload_waves(len), waves, "{len} bytes");
            let window = commit_window(len);
            assert!(window >= last, "{len} bytes: never shorter for more bytes");
            last = window;
        }
        // Legacy: the 908-byte endorsement and the `Commit` never fit one transaction beside the
        // buffer's creation, so even one small record is two waves.
        assert_eq!((upload_waves(22), commit_window(22)), (2, COMMIT_BASE + 2 * (WAVE_SLOTS + LAND_SLOTS)));
        assert_eq!(commit_window(22), 168);
        assert_eq!((upload_waves(rq::MAX_BUFFER as usize), commit_window(rq::MAX_BUFFER as usize)), (11, rq::MAX_COMMIT_WINDOW_SLOTS));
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
                pad: [5; 32],
                salt: [6; 32],
                bond: bonded.then_some(bond),
            };
            let body = c.body();
            assert_eq!(&body[ix::WRITE_RECORDS as usize..], &records[..], "the records from WRITE_RECORDS");
            let fits = |ixs: &[Instruction]| {
                if v1 {
                    soltx::v1(ixs, &[&kp], &[0; 32]).is_ok()
                } else {
                    let mut all = soltx::compute_budget(soltx::CU_LIMIT, 0).to_vec();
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
                assert_eq!(last.accounts.len(), if bonded { 8 } else { 4 }, "{what}");
                assert!(last.accounts[2].writable && last.accounts[2].address == [4; 32], "{what}: the seat, writable (its leaf is marked)");
                if bonded {
                    assert_eq!(last.accounts[4].address, bond.prover_token);
                    assert_eq!(last.accounts[7].address, soltx::TOKEN_2022);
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
