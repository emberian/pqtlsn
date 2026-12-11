//! The prover's commitment, sent by the prover itself ([`crate::soltx`]): the buffer's creation
//! with `Commit` (the statement, kind 2), the writes of the response records and `Seal` with the
//! pad, in as few waits for the cluster as the transaction size allows ([`upload`]); and
//! [`TxCommitter`], the [`Committer`] that sends them through the prover's [`RpcChain`]. The
//! account lists are `pqtlsn_sol_wire::ix`'s.

use crate::chain::{wait_committed, ChainView, Committer, RpcChain};
use crate::soltx::{self, AccountMeta, Address, Instruction, Keypair, TxError};
use pqtlsn_crypto::platform::{sleep, Duration, Instant};
use pqtlsn_mpc::error::{MpcError, Result};
use pqtlsn_sol_wire::account::request as rq;
use pqtlsn_sol_wire::ix;
use pqtlsn_wire::statement::SHARED_LEN as STATEMENT_LEN;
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

/// What a prover commits for one session.
#[derive(Clone, Copy, Debug)]
pub struct Commitment<'a> {
    pub program: Address,
    pub submitter: Address,
    pub request: Address,
    /// The request's seat ([`rq::SEAT`]).
    pub seat: Address,
    /// The bytes of the session's statement: the 355 of a kind-2 statement, the one kind the
    /// program commits (another is refused there, not here).
    pub statement: &'a [u8],
    /// The response records as the wire carried them, concatenated.
    pub records: &'a [u8],
    pub pad: [u8; 32],
    pub salt: [u8; 32],
}

impl Commitment<'_> {
    fn ix(&self, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
        Instruction { program: self.program, accounts, data }
    }

    fn buffer(&self) -> Address {
        buffer(&self.program, &self.submitter, &self.request)
    }

    /// The system program's creation of the buffer, `BUFFER_HEAD` plus the records' bytes owned
    /// by the program, `rent` lamports from the submitter: a transfer and `AllocateWithSeed`
    /// (which assigns it too), not `CreateAccountWithSeed`, which refuses an address anyone sent
    /// lamports to first ([`ix::COMMIT`]).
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
        alloc.extend(((rq::BUFFER_HEAD + self.records.len()) as u64).to_le_bytes());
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

    /// `Commit`: `[submitter s, request w, seat, buffer w]`, the statement and the buffer's length.
    #[must_use]
    pub fn commit(&self) -> Instruction {
        let mut d = vec![0u8; 1 + self.statement.len() + 4];
        let n = ix::commit(&mut d, self.statement, self.records.len() as u32).expect("sized for the statement");
        d.truncate(n);
        let a = vec![
            AccountMeta::readonly_signer(self.submitter),
            AccountMeta::writable(self.request),
            AccountMeta::readonly(self.seat),
            AccountMeta::writable(self.buffer()),
        ];
        self.ix(a, d)
    }

    /// `Write`: `[submitter s, request, buffer w]`, `bytes` at `offset`.
    #[must_use]
    pub fn write(&self, offset: u32, bytes: &[u8]) -> Instruction {
        let mut d = vec![0u8; 5 + bytes.len()];
        let n = ix::write(&mut d, offset, bytes).expect("sized");
        d.truncate(n);
        let a = vec![AccountMeta::readonly_signer(self.submitter), AccountMeta::readonly(self.request), AccountMeta::writable(self.buffer())];
        self.ix(a, d)
    }

    /// `Seal`: `[submitter s, request w, buffer]`, the pad and salt and `Keccak-256` of the
    /// records.
    #[must_use]
    pub fn seal(&self) -> Instruction {
        let r = pqtlsn_wire::records::buffer_commitment(&pqtlsn_crypto::keccak::Keccak256, &[self.records]);
        let mut d = vec![0u8; ix::SEAL_LEN];
        let n = ix::seal(&mut d, &self.pad, &self.salt, &r).expect("SEAL_LEN bytes");
        d.truncate(n);
        let a = vec![AccountMeta::readonly_signer(self.submitter), AccountMeta::writable(self.request), AccountMeta::readonly(self.buffer())];
        self.ix(a, d)
    }
}

/// The transactions that put commitment `c` on-chain, in stages: the transactions of one stage
/// are independent, and a stage goes out once the one before it has landed. `head`: the buffer's
/// creation (its rent `rent`) and `Commit` are still to be sent (not when the request already
/// holds this statement from this submitter). `fits` says whether one transaction carries a list
/// of instructions. Every stage is a wait for the cluster, so the plan has as few as `fits`
/// allows: everything in one transaction when it fits; otherwise the head with the first bytes,
/// the writes of the middle together, and the last bytes with `Seal`. The program takes
/// `Commit`, `Write` and `Seal` in one transaction as it takes them in three: each requires the
/// request claimed and unsealed, and only `Seal` changes that.
#[must_use]
pub fn upload(c: &Commitment<'_>, head: bool, rent: u64, fits: impl Fn(&[Instruction]) -> bool) -> Vec<Vec<Vec<Instruction>>> {
    let buf = c.records;
    let head: Vec<Instruction> = if head { c.create_buffer(rent).into_iter().chain([c.commit()]).collect() } else { Vec::new() };
    let seal = [c.seal()];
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
    if room(&head, 0, &seal) == buf.len() {
        return vec![vec![tx(&head, 0, buf.len(), &seal)]];
    }
    let mut stages = Vec::new();
    let first = if head.is_empty() { 0 } else { room(&head, 0, &[]) };
    if !head.is_empty() {
        stages.push(vec![tx(&head, 0, first, &[])]);
    }
    // The last bytes go with the seal; the middle in writes as large as fit alone.
    let last = room(&[], first, &seal);
    let last_at = buf.len() - last;
    let alone = room(&[], first, &[]).max(1);
    let middle: Vec<_> = (first..last_at).step_by(alone).map(|at| tx(&[], at, alone.min(last_at - at), &[])).collect();
    if !middle.is_empty() {
        stages.push(middle);
    }
    stages.push(vec![tx(&[], last_at, last, &seal)]);
    stages
}

/// The prover's [`Committer`] that sends its own transactions: as the submitter `submitter`
/// (paying), through `chain` (the prover's view: its endpoints and commitment), legacy or v1
/// transactions, waiting at most `timeout` for each and for the whole. Decided from the chain, so
/// that a pass whose answers were lost is finished by the next: a request that already holds this
/// statement from this submitter is not committed again, and a sealed one is done.
pub struct TxCommitter {
    pub chain: Arc<RpcChain>,
    pub submitter: Keypair,
    /// v1 transactions (SIMD-0385); legacy otherwise.
    pub v1: bool,
    /// Micro-lamports per compute unit every transaction offers (`SetComputeUnitPrice` in a legacy
    /// one, [`soltx::V1Config::priced`] in a v1 one).
    pub priority: u64,
    pub timeout: Duration,
}

impl TxCommitter {
    fn signed(&self, ixs: &[Instruction], blockhash: &[u8; 32]) -> soltx::TxResult<soltx::Signed> {
        if self.v1 {
            soltx::v1_with(ixs, &[&self.submitter], blockhash, &soltx::V1Config::priced(self.priority))
        } else {
            let mut all = ixs.to_vec();
            all.extend(soltx::compute_budget(soltx::CU_LIMIT, self.priority));
            soltx::legacy(&all, &[&self.submitter], blockhash)
        }
    }
}

/// Transactions of one stage in flight at once: each polls for its own confirmation, and a
/// public endpoint limits a client's request rate.
pub const TOGETHER: usize = 8;

/// Why one pass at a commitment failed: for good (the program refused a transaction), or worth
/// another pass from what the chain then holds.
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
    /// One pass from what the chain holds now: nothing if the request holds this statement from
    /// this submitter sealed; the writes and `Seal` if it holds it unsealed; else everything.
    fn pass(
        &self,
        request: &[u8; 32],
        statement: &[u8; STATEMENT_LEN],
        buf: &[u8],
        pad: &[u8; 32],
        salt: &[u8; 32],
        digest: &[u8; 32],
    ) -> std::result::Result<(), Pass> {
        let me = self.submitter.address();
        let d = self.chain.account(request).map_err(Pass::Again)?.ok_or(Pass::Final(MpcError::Refused("the request account is gone")))?;
        let at = |o: usize| -> Option<[u8; 32]> { d.get(o..o + 32)?.try_into().ok() };
        let seat = at(rq::SEAT).ok_or(Pass::Final(MpcError::Refused("not a request account")))?;
        let ours = at(rq::SUBMITTER) == Some(me) && at(rq::STATEMENT_DIGEST) == Some(*digest);
        if ours && d.get(rq::SEALED).is_some_and(|s| *s != 0) {
            return Ok(());
        }
        let c = Commitment {
            program: self.chain.cluster.program_id,
            submitter: me,
            request: *request,
            seat,
            statement,
            records: buf,
            pad: *pad,
            salt: *salt,
        };
        let rent = if ours { 0 } else { self.chain.rent_exempt(rq::BUFFER_HEAD + buf.len()).map_err(pass_error)? };
        for stage in upload(&c, !ours, rent, |ixs| self.signed(ixs, &[0; 32]).is_ok()) {
            for wave in stage.chunks(TOGETHER) {
                let blockhash = self.chain.latest_blockhash().map_err(pass_error)?;
                let txs = wave.iter().map(|ixs| self.signed(ixs, &blockhash)).collect::<soltx::TxResult<Vec<_>>>().map_err(pass_error)?;
                std::thread::scope(|s| {
                    let sent: Vec<_> = txs.iter().map(|tx| s.spawn(move || self.chain.submit(tx, self.timeout))).collect();
                    sent.into_iter()
                        .map(|h| h.join().unwrap_or(Err(TxError::Build("a sending thread panicked"))))
                        .collect::<soltx::TxResult<Vec<()>>>()
                })
                .map_err(pass_error)?;
            }
        }
        Ok(())
    }
}

impl Committer for TxCommitter {
    /// Sends what [`upload`] plans, decided from the chain: a pass whose answers were lost (a
    /// transaction landed, its reply did not) is finished by the next, until `timeout`; a
    /// transaction the program refused ends it. Returns once this prover's view shows the
    /// commitment.
    fn commit(
        &self,
        request: &[u8; 32],
        statement: &[u8; STATEMENT_LEN],
        resp_commit: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> Result<()> {
        use pqtlsn_wire::Keccak;
        let buf = records.concat();
        if pqtlsn_wire::records::buffer_commitment(&pqtlsn_crypto::keccak::Keccak256, &[&buf]) != *resp_commit {
            return Err(MpcError::Malformed("records other than the response commitment's"));
        }
        let digest = pqtlsn_crypto::keccak::Keccak256.hash(statement);
        let start = Instant::now();
        loop {
            match self.pass(request, statement, &buf, pad, salt, &digest) {
                Ok(()) => break,
                Err(Pass::Final(e)) => return Err(e),
                Err(Pass::Again(e)) if start.elapsed() >= self.timeout => return Err(e),
                Err(Pass::Again(_)) => sleep(Duration::from_secs(2)),
            }
        }
        wait_committed(&*self.chain, request, &digest, Duration::from_millis(500), self.timeout).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        };
        let ixs = [Instruction { program: [9; 32], accounts: vec![], data: vec![1] }];
        let bh = [3; 32];
        let priced = soltx::v1_with(&ixs, &[&c(0).submitter], &bh, &soltx::V1Config::priced(2_000)).unwrap();
        assert_eq!(c(2_000).signed(&ixs, &bh).unwrap().bytes, priced.bytes);
        assert_eq!(c(0).signed(&ixs, &bh).unwrap().bytes, soltx::v1(&ixs, &[&c(0).submitter], &bh).unwrap().bytes, "no fee: none offered");
        assert_ne!(priced.bytes, soltx::v1(&ixs, &[&c(0).submitter], &bh).unwrap().bytes);
        assert_eq!(soltx::V1Config::priced(2_000).priority_fee, Some((2_000 * u64::from(soltx::CU_LIMIT)).div_ceil(1_000_000)));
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

    /// An upload writes every byte of the buffer exactly once, each transaction fits, the head
    /// (buffer, `Commit`) is first and `Seal` last; a small response is one transaction, a large one
    /// as few stages as fit (three), legacy or v1.
    #[test]
    fn an_upload_writes_the_buffer_once_in_transactions_that_fit() {
        let kp = Keypair::from_seed(&[1; 32]);
        let statement = [7u8; STATEMENT_LEN];
        for (len, v1, stages_want) in [(200, false, 1), (300, false, 2), (2_500, true, 1), (20_000, false, 3), (65_000, true, 3)] {
            let records: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let c = Commitment {
                program: [2; 32],
                submitter: kp.address(),
                request: [3; 32],
                seat: [4; 32],
                statement: &statement,
                records: &records,
                pad: [5; 32],
                salt: [6; 32],
            };
            let fits = |ixs: &[Instruction]| {
                if v1 {
                    soltx::v1(ixs, &[&kp], &[0; 32]).is_ok()
                } else {
                    let mut all = soltx::compute_budget(soltx::CU_LIMIT, 0).to_vec();
                    all.extend_from_slice(ixs);
                    soltx::legacy(&all, &[&kp], &[0; 32]).is_ok()
                }
            };
            for head in [true, false] {
                let plan = upload(&c, head, 1_000, fits);
                assert!(plan.iter().flatten().all(|t| fits(t)), "{len} {v1} {head}");
                let mut at = 0;
                for (o, n) in writes(&plan) {
                    assert_eq!(o as usize, at, "{len} {v1} {head}: in order, no gap or overlap");
                    assert_eq!(
                        &records[at..at + n],
                        &plan
                            .iter()
                            .flatten()
                            .flatten()
                            .find(|i| i.data.first() == Some(&ix::WRITE) && i.data[1..5] == o.to_le_bytes())
                            .unwrap()
                            .data[5..]
                    );
                    at += n;
                }
                assert_eq!(at, len, "every byte");
                let all: Vec<&Instruction> = plan.iter().flatten().flatten().collect();
                assert_eq!(all.last().unwrap().data[0], ix::SEAL);
                assert_eq!(all.iter().filter(|i| i.program == [2; 32] && i.data[0] == ix::COMMIT).count(), usize::from(head));
                if head {
                    assert_eq!(
                        (all[0].program, all[1].program, all[2].data[0]),
                        (soltx::SYSTEM, soltx::SYSTEM, ix::COMMIT),
                        "the buffer, then Commit"
                    );
                    assert_eq!(&all[2].data[1..1 + STATEMENT_LEN], &statement[..]);
                }
                if head {
                    assert_eq!(plan.len(), stages_want, "{len} {v1} {head}");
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
