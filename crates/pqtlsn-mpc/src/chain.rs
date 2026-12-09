//! Chain-ordered release ([`crate::quorum::ReleaseOrder::ChainOrdered`]): the seats release their
//! shares of `SATS_0` only after they see, on a Solana cluster at finalized commitment, the
//! response commitment the session's submitter posted for the session's request account. The chain
//! witnesses the order, so the seats never see, relay or vouch for the response, and a Solana
//! program opens it itself from the revealed secret.
//!
//! A seat reads the chain through [`ChainView`]: tests use [`FakeChain`]; a daemon uses
//! [`RpcChain`], a JSON-RPC client of at least two endpoints the seat's operator chooses (each a
//! validator on its own host or HTTPS), which must agree on every finalized read (plan attack A9,
//! sol-review-3 L1), so a fault needs `t` seats deceived by every source they read.
//!
//! What a seat requires, and which attack of the plan each check answers:
//!
//! * before it runs a session for request account `A` ([`check_registered`]): `A` is a request
//!   account of the program the seat watches, claimed by a submitter (who posted a bond), before
//!   its deadline, accepting this engine (A5: every session is registered and bonded before it
//!   runs, so a prover cannot run many and reveal the one it likes without forfeiting);
//! * the configuration (`Config::check`): the authenticated engine, or the two-party
//!   garble-then-prove engine, with the key exchange shared; the request joint, sent by the prover
//!   (A1, A3);
//! * at signing: exactly one request record (A3), the statement names the program, cluster and
//!   submitter the seat read itself, and one statement per request account
//!   ([`crate::identity::JortsSeat`], A5);
//! * before signing and releasing ([`wait_committed`]): the account at **finalized** commitment
//!   (A8) holds the digest of the very statement this seat accepted, which only the submitter
//!   could have posted (A10; the program checks the signer), before the deadline;
//! * the request's seat set lists this seat's own Jorts key at its seat index with its own owner
//!   ([`check_seat`]), so a requester cannot name a set that pays the seats' share to itself;
//! * the release ([`pqtlsn_sol_wire::release::SeatRelease`]) is signed over the response
//!   commitment and record count the seat read itself from that finalized account, and posted by
//!   the seat ([`Releaser`]), once per request account ([`crate::identity::JortsSeat`]): a signature
//!   for one commitment opens no other, and the prover never holds a release the chain has not
//!   seen.
//!
//! Under the garble-then-prove engine the notary opens its inputs and checks the proof only after
//! that, and signs only if the proof verifies: records fabricated after a peek get no signature.

use crate::error::{MpcError, Result};
use pqtlsn_sol_wire::account::request;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The program and cluster a party watches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cluster {
    pub program_id: [u8; 32],
    pub genesis: [u8; 32],
}

/// What a seat reads from the chain, every answer at finalized commitment.
pub trait ChainView: Send + Sync {
    /// The program whose request accounts this party reads, and the cluster's genesis hash (the
    /// operator's configuration, not the chain's answer).
    fn cluster(&self) -> Cluster;
    /// The data of `address` if it exists and the program owns it.
    fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>>;
    /// The last finalized slot.
    fn finalized_slot(&self) -> Result<u64>;
    /// The data of the `SlotHashes` sysvar at finalized commitment ([`pqtlsn_sol_wire::slots`]).
    fn slot_hashes(&self) -> Result<Vec<u8>>;
}

/// How the prover gets its commitment on-chain: post `Commit { statement, resp_commit,
/// n_records, pad, salt }` as the submitter (`resp_commit` is
/// [`crate::quorum::response_commitment`] of `records`, the response as received; `pad` and
/// `salt` open the statement's [`crate::quorum::pad_commitment`]), and return once it is finalized.
pub trait Committer: Send + Sync {
    fn commit(
        &self,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        resp_commit: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> Result<()>;
}

/// How a seat posts its release: `Release { seat, share, sig }` for request account `request`,
/// returning once the transaction is confirmed (the program checks everything; a release that does
/// not land is retried with the very same signature, [`crate::identity::JortsSeat::release`]).
pub trait Releaser: Send + Sync {
    fn release(&self, request: &[u8; 32], seat: u8, share: &[u8; 32], sig: &[u8]) -> Result<()>;
}

/// The fields of a request account a seat reads ([`pqtlsn_sol_wire::account::request`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub state: u8,
    /// The escrow was paid out: nothing more is taken, a release included.
    pub settled: bool,
    pub seat_set: [u8; 32],
    pub submitter: [u8; 32],
    pub template: [u8; 32],
    pub statement_digest: [u8; 32],
    pub resp_commit: [u8; 32],
    pub n_records: u32,
    pub released_seats: u32,
    pub deadline_slot: u64,
    pub commit_slot: u64,
    pub claim_slot: u64,
    pub claim_window: u64,
}

fn at<const N: usize>(b: &[u8], i: usize) -> Option<[u8; N]> {
    b.get(i..i + N)?.try_into().ok()
}

impl Registration {
    /// Read a request account; `None` unless it carries the request magic.
    #[must_use]
    pub fn read(b: &[u8]) -> Option<Self> {
        if at::<8>(b, 0)? != request::MAGIC {
            return None;
        }
        Some(Self {
            state: *b.get(request::STATE)?,
            settled: *b.get(request::SETTLED)? != 0,
            seat_set: at(b, request::SEAT_SET)?,
            submitter: at(b, request::SUBMITTER)?,
            template: at(b, request::TEMPLATE)?,
            statement_digest: at(b, request::STATEMENT_DIGEST)?,
            resp_commit: at(b, request::RESP_COMMIT)?,
            n_records: u32::from_le_bytes(at(b, request::N_RECORDS)?),
            released_seats: u32::from_le_bytes(at(b, request::RELEASED_SEATS)?),
            deadline_slot: u64::from_le_bytes(at(b, request::DEADLINE_SLOT)?),
            commit_slot: u64::from_le_bytes(at(b, request::COMMIT_SLOT)?),
            claim_slot: u64::from_le_bytes(at(b, request::CLAIM_SLOT)?),
            claim_window: u64::from_le_bytes(at(b, request::CLAIM_WINDOW)?),
        })
    }
}

/// What a seat in another process reads the chain with ([`crate::remote::NotaryLimits::chain`]):
/// the view, how often it polls for the commitment and how long it waits for it, how it posts its
/// release, and the Solana key that owns its seat in a seat set.
#[derive(Clone)]
pub struct ChainSeat {
    pub view: std::sync::Arc<dyn ChainView>,
    pub poll: Duration,
    pub timeout: Duration,
    pub releaser: Option<std::sync::Arc<dyn Releaser>>,
    pub owner: [u8; 32],
}

impl std::fmt::Debug for ChainSeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainSeat").field("cluster", &self.view.cluster()).field("poll", &self.poll).field("timeout", &self.timeout).finish()
    }
}

impl ChainSeat {
    /// Give a seat's session this chain.
    pub fn attach(&self, sp: &mut crate::session::SessionParty) {
        sp.set_chain(self.view.clone(), None);
        sp.set_chain_poll(self.poll, self.timeout);
        if let Some(r) = &self.releaser {
            sp.set_releaser(r.clone(), self.owner);
        }
    }
}

/// Before a session for `account` runs: it is a request account of the watched program, claimed
/// (by a bonded pool prover, or by its requester as its own prover), and not past its deadline.
/// Either engine (design D5). Returns it.
pub fn check_registered(view: &dyn ChainView, account: &[u8; 32]) -> Result<Registration> {
    let r = view
        .account(account)?
        .as_deref()
        .and_then(Registration::read)
        .ok_or(MpcError::Refused("the context is not a request account of the program"))?;
    if r.state != request::CLAIMED || r.submitter == [0; 32] {
        return Err(MpcError::Refused("the request account is not claimed by a bonded submitter"));
    }
    if view.finalized_slot()? >= r.deadline_slot {
        return Err(MpcError::Refused("the request's deadline has passed"));
    }
    Ok(r)
}

/// The request's seat set (an account of the watched program) lists, at seat index `seat`, this
/// seat's Jorts key `pk` and its owner `owner` (sol-review F7): a seat works only for a set that
/// pays its share of the fee to its own operator.
pub fn check_seat(view: &dyn ChainView, reg: &Registration, seat: usize, pk: &[u8; pqtlsn_sol_wire::jorts::PK_LEN], owner: &[u8; 32]) -> Result<()> {
    use pqtlsn_sol_wire::account::seats as st;
    let set = view.account(&reg.seat_set)?.ok_or(MpcError::Refused("the request's seat set is not an account of the program"))?;
    if set.get(..8) != Some(&st::MAGIC[..]) || set.len() < st::LEN || seat >= usize::from(set[st::N]) {
        return Err(MpcError::Refused("the request's seat set has no seat at this seat's index"));
    }
    let at = st::seat(seat);
    if set[at + st::PK_SEED..at + st::PK_SEED + pqtlsn_sol_wire::jorts::PK_LEN] != pk[..] || set[at + st::OWNER..at + st::OWNER + 32] != owner[..] {
        return Err(MpcError::Refused("the request's seat set does not list this seat's key and owner at its index"));
    }
    Ok(())
}

/// The session's slot ([`crate::session::Config::chain_slot`]) is one the request allows and the
/// chain knows: at or after the claim, inside the claim window, and in the cluster's `SlotHashes`
/// at finalized commitment with exactly `hash`. A session whose configuration names it was set up
/// after that slot was finalized, so after the claim.
pub fn check_slot(view: &dyn ChainView, reg: &Registration, slot: u64, hash: &[u8; 32]) -> Result<()> {
    if slot < reg.claim_slot || slot > reg.claim_slot.saturating_add(reg.claim_window) {
        return Err(MpcError::Refused("the session's slot is outside the request's claim window"));
    }
    if pqtlsn_sol_wire::slots::hash_of(&view.slot_hashes()?, slot) != Some(*hash) || *hash == [0; 32] {
        return Err(MpcError::Refused("the session's slot hash is not the chain's"));
    }
    Ok(())
}

/// The slot a prover names for a session on request `account`: the newest `SlotHashes` entry at
/// finalized commitment inside the claim window ([`check_slot`]). Right after the claim finalizes
/// the newest entry can still be older than the claim, and every seat would refuse it; this waits,
/// polling every `poll`, until the sysvar holds a slot at or after the claim. Refused when the
/// account is not a claimed request, when the claim window is past before any entry falls in it,
/// and when `timeout` elapses first.
pub fn session_slot(view: &dyn ChainView, account: &[u8; 32], poll: Duration, timeout: Duration) -> Result<(u64, [u8; 32])> {
    let start = Instant::now();
    loop {
        let reg = view
            .account(account)?
            .as_deref()
            .and_then(Registration::read)
            .filter(|r| r.state == request::CLAIMED)
            .ok_or(MpcError::Refused("the context is not a claimed request account of the program"))?;
        let window_end = reg.claim_slot.saturating_add(reg.claim_window);
        let data = view.slot_hashes()?;
        let mut entries = pqtlsn_sol_wire::slots::entries(&data).ok_or(MpcError::Malformed("SlotHashes"))?;
        if let Some(e) = entries.find(|(s, _)| *s >= reg.claim_slot && *s <= window_end) {
            return Ok(e);
        }
        if pqtlsn_sol_wire::slots::newest(&data).is_some_and(|(s, _)| s > window_end) {
            return Err(MpcError::Refused("the request's claim window passed before the session could name a slot in it"));
        }
        if start.elapsed() >= timeout {
            return Err(MpcError::Refused("no finalized slot at or after the claim within the timeout"));
        }
        std::thread::sleep(poll);
    }
}

/// Wait until `account`, at finalized commitment, holds `digest` as its committed statement
/// digest (the state is then committed or later). Refused at once if another statement was
/// committed, and when the deadline passes or `timeout` elapses first.
pub fn wait_committed(view: &dyn ChainView, account: &[u8; 32], digest: &[u8; 32], poll: Duration, timeout: Duration) -> Result<Registration> {
    let start = Instant::now();
    loop {
        let r = view.account(account)?.as_deref().and_then(Registration::read).ok_or(MpcError::Refused("the request account is gone"))?;
        if r.state >= request::COMMITTED && r.state != request::EXPIRED {
            if r.statement_digest != *digest {
                return Err(MpcError::Refused("another statement was committed for this request"));
            }
            // The program refuses a late commitment; a seat does not rest on that alone.
            if r.commit_slot >= r.deadline_slot {
                return Err(MpcError::Refused("the commitment came after the request's deadline"));
            }
            return Ok(r);
        }
        if r.state == request::EXPIRED || view.finalized_slot()? >= r.deadline_slot {
            return Err(MpcError::Refused("the request's deadline passed before the commitment"));
        }
        if start.elapsed() >= timeout {
            return Err(MpcError::Refused("no finalized commitment within the timeout"));
        }
        std::thread::sleep(poll);
    }
}

/// Whether the program takes a release for `r` now (until its release window ends): committed,
/// or past the secret's reconstruction and not yet settled. A seat slower than the first `t` is
/// paid as they are (design §2.4, U6).
#[must_use]
pub fn takes_releases(r: &Registration) -> bool {
    (request::COMMITTED..=request::NO_ANSWER).contains(&r.state) && !r.settled
}

/// How long a seat waits for a release it posted to show at finalized commitment before it posts
/// the same signed release again (finality is about 32 slots, some 13 s).
pub const REPOST_AFTER: Duration = Duration::from_secs(20);

/// Post seat `seat`'s release and post the same signed release again until the request account
/// shows it at finalized commitment. A post that was confirmed on a fork the cluster then dropped
/// never reaches the canonical chain; a post the RPC lost never lands at all; either way the seat
/// has spent the leaf and journaled the signature, and only the finalized account says the release
/// is there. A failed post is not final either (the first may have landed meanwhile, and the
/// program refuses a second): what decides is the finalized account. Refused when the account
/// shows the request released without this seat (the program takes no release after that), when
/// the finalized slot is past `release_end` (the last slot a release can land), or after
/// `timeout`; the last post's error, if any, is returned then.
#[allow(clippy::too_many_arguments)]
pub fn post_until_finalized(
    view: &dyn ChainView,
    releaser: &dyn Releaser,
    request: &[u8; 32],
    seat: u8,
    share: &[u8; 32],
    sig: &[u8],
    release_end: u64,
    poll: Duration,
    repost: Duration,
    timeout: Duration,
) -> Result<()> {
    let start = Instant::now();
    let mut last = None;
    loop {
        let posted = Instant::now();
        last = releaser.release(request, seat, share, sig).err().or(last);
        loop {
            let r = view.account(request)?.as_deref().and_then(Registration::read).ok_or(MpcError::Refused("the request account is gone"))?;
            if r.released_seats & (1 << seat) != 0 {
                return Ok(());
            }
            if !takes_releases(&r) {
                return Err(MpcError::Refused("the request settled or expired without this seat's release"));
            }
            if view.finalized_slot()? > release_end || start.elapsed() >= timeout {
                return Err(last.unwrap_or(MpcError::Refused("the release did not finalize in its window")));
            }
            if posted.elapsed() >= repost {
                break;
            }
            std::thread::sleep(poll);
        }
    }
}

/// An in-memory chain for tests: accounts by address, a finalized slot, and a [`Committer`] that
/// writes the commitment into the request account as the program would (only from the account's
/// submitter, only once, only while claimed).
#[derive(Default)]
pub struct FakeChain {
    pub cluster: Cluster,
    pub accounts: Mutex<HashMap<[u8; 32], Vec<u8>>>,
    pub slot: Mutex<u64>,
    /// The commitments posted, finalized or not: `(account, digest, finalized)`.
    pub pending: Mutex<Vec<([u8; 32], [u8; 32], bool)>>,
    /// The seat set request accounts registered from now on name ([`FakeChain::add_seat_set`]).
    pub seat_set: Mutex<[u8; 32]>,
    /// Whose key the fake committer posts with.
    pub poster: Mutex<[u8; 32]>,
    /// Post commitments without ever finalizing them (a confirmed-but-unfinalized commitment).
    pub never_finalize: Mutex<bool>,
    /// `SlotHashes`, newest first.
    pub slot_hashes: Mutex<Vec<(u64, [u8; 32])>>,
    /// The releases posted: `(request, seat, share, signature)`.
    pub releases: Mutex<Vec<([u8; 32], u8, [u8; 32], Vec<u8>)>>,
}

impl FakeChain {
    /// The hash of `slot` (a function of it, for tests), entered in `SlotHashes` as its newest.
    pub fn add_slot(&self, slot: u64) -> [u8; 32] {
        use pqtlsn_sol_wire::Keccak;
        let h = pqtlsn_crypto::keccak::Keccak256.hashv(&[b"fake slot", &slot.to_le_bytes()]);
        self.slot_hashes.lock().unwrap().insert(0, (slot, h));
        h
    }

    /// A claimed request account at `address` for the request template of digest `template`
    /// (claimed at slot 0, its claim window up to the deadline).
    pub fn register(&self, address: [u8; 32], submitter: [u8; 32], deadline_slot: u64, template: [u8; 32]) {
        let mut b = vec![0u8; request::HEAD_LEN];
        b[..8].copy_from_slice(&request::MAGIC);
        b[request::STATE] = request::CLAIMED;
        b[request::TEMPLATE..request::TEMPLATE + 32].copy_from_slice(&template);
        b[request::SEAT_SET..request::SEAT_SET + 32].copy_from_slice(&*self.seat_set.lock().unwrap());
        b[request::SUBMITTER..request::SUBMITTER + 32].copy_from_slice(&submitter);
        b[request::DEADLINE_SLOT..request::DEADLINE_SLOT + 8].copy_from_slice(&deadline_slot.to_le_bytes());
        b[request::CLAIM_WINDOW..request::CLAIM_WINDOW + 8].copy_from_slice(&deadline_slot.to_le_bytes());
        self.accounts.lock().unwrap().insert(address, b);
        *self.poster.lock().unwrap() = submitter;
    }

    /// A seat set at `address` listing `seats` (`(owner, Jorts public key)`, in seat order); the
    /// request accounts registered afterwards name it.
    pub fn add_seat_set(&self, address: [u8; 32], seats: &[([u8; 32], [u8; pqtlsn_sol_wire::jorts::PK_LEN])]) {
        use pqtlsn_sol_wire::account::seats as st;
        let mut b = vec![0u8; st::LEN];
        b[..8].copy_from_slice(&st::MAGIC);
        b[st::N] = seats.len() as u8;
        for (k, (owner, pk)) in seats.iter().enumerate() {
            let at = st::seat(k);
            b[at + st::OWNER..at + st::OWNER + 32].copy_from_slice(owner);
            b[at + st::PK_SEED..at + st::PK_SEED + pk.len()].copy_from_slice(pk);
        }
        self.accounts.lock().unwrap().insert(address, b);
        *self.seat_set.lock().unwrap() = address;
    }

    /// Write a commitment for `address` as the program's `Commit` would, if `poster` is its
    /// submitter, it is still claimed and its deadline has not passed; finalized unless [`FakeChain::never_finalize`].
    pub fn post(&self, address: &[u8; 32], poster: &[u8; 32], digest: &[u8; 32]) -> bool {
        self.post_commitment(address, poster, digest, &[0; 32], 1, &[0; 32])
    }

    /// The pad a commitment for `address` carried.
    pub fn pad(&self, address: &[u8; 32]) -> Option<[u8; 32]> {
        let accounts = self.accounts.lock().unwrap();
        let b = accounts.get(address)?;
        (b[request::STATE] != request::CLAIMED).then(|| b[request::PAD..request::PAD + 32].try_into().unwrap())
    }

    /// [`FakeChain::post`] with the response commitment and record count.
    pub fn post_commitment(&self, address: &[u8; 32], poster: &[u8; 32], digest: &[u8; 32], resp: &[u8; 32], n_records: u32, pad: &[u8; 32]) -> bool {
        let mut accounts = self.accounts.lock().unwrap();
        let Some(b) = accounts.get_mut(address) else { return false };
        let slot = *self.slot.lock().unwrap();
        let deadline = u64::from_le_bytes(b[request::DEADLINE_SLOT..request::DEADLINE_SLOT + 8].try_into().unwrap());
        if b[request::STATE] != request::CLAIMED || b[request::SUBMITTER..request::SUBMITTER + 32] != poster[..] || slot >= deadline {
            return false;
        }
        let finalized = !*self.never_finalize.lock().unwrap();
        self.pending.lock().unwrap().push((*address, *digest, finalized));
        if finalized {
            b[request::STATE] = request::COMMITTED;
            b[request::STATEMENT_DIGEST..request::STATEMENT_DIGEST + 32].copy_from_slice(digest);
            b[request::RESP_COMMIT..request::RESP_COMMIT + 32].copy_from_slice(resp);
            b[request::N_RECORDS..request::N_RECORDS + 4].copy_from_slice(&n_records.to_le_bytes());
            b[request::COMMIT_SLOT..request::COMMIT_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
            b[request::PAD..request::PAD + 32].copy_from_slice(pad);
        }
        true
    }
}

impl ChainView for FakeChain {
    fn cluster(&self) -> Cluster {
        self.cluster
    }

    fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        Ok(self.accounts.lock().unwrap().get(address).cloned())
    }

    fn finalized_slot(&self) -> Result<u64> {
        Ok(*self.slot.lock().unwrap())
    }

    fn slot_hashes(&self) -> Result<Vec<u8>> {
        let e = self.slot_hashes.lock().unwrap();
        let mut d = (e.len() as u64).to_le_bytes().to_vec();
        for (s, h) in e.iter() {
            d.extend_from_slice(&s.to_le_bytes());
            d.extend_from_slice(h);
        }
        Ok(d)
    }
}

impl Committer for FakeChain {
    fn commit(
        &self,
        statement: &[u8; pqtlsn_sol_wire::statement::STATEMENT_LEN],
        resp: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> Result<()> {
        use pqtlsn_sol_wire::Keccak;
        let w = pqtlsn_sol_wire::statement::Statement::from_bytes(statement).map_err(|_| MpcError::Malformed("statement"))?;
        // As the program: a pad that does not open the statement's commitment is refused.
        if crate::quorum::pad_commitment(pad, salt) != w.pad_commit {
            return Err(MpcError::Refused("the program refused the pad"));
        }
        let poster = *self.poster.lock().unwrap();
        if self.post_commitment(&w.request_account, &poster, &pqtlsn_crypto::keccak::Keccak256.hash(statement), resp, records.len() as u32, pad) {
            Ok(())
        } else {
            Err(MpcError::Refused("the program refused the commitment"))
        }
    }
}

/// The fake chain takes a release as the program's `Release` would, once per seat, while the
/// request is committed: the signature over the stored commitment, the seat's bit set.
impl Releaser for FakeChain {
    fn release(&self, request: &[u8; 32], seat: u8, share: &[u8; 32], sig: &[u8]) -> Result<()> {
        use pqtlsn_sol_wire::account::seats as st;
        let mut accounts = self.accounts.lock().unwrap();
        let b = accounts.get(request).ok_or(MpcError::Refused("no such request"))?.clone();
        let reg = Registration::read(&b).ok_or(MpcError::Refused("no such request"))?;
        let set = accounts.get(&reg.seat_set).ok_or(MpcError::Refused("no seat set"))?;
        let at = st::seat(usize::from(seat));
        let pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN] =
            set[at + st::PK_SEED..at + st::PK_SEED + pqtlsn_sol_wire::jorts::PK_LEN].try_into().expect("40 bytes");
        let rel = pqtlsn_sol_wire::release::SeatRelease {
            program_id: self.cluster.program_id,
            request: *request,
            statement_digest: reg.statement_digest,
            resp_commit: reg.resp_commit,
            n_records: reg.n_records,
            seat,
            share: *share,
        };
        let sig: &[u8; pqtlsn_sol_wire::jorts::SIG_LEN] = sig.try_into().map_err(|_| MpcError::Malformed("release signature"))?;
        if reg.state != request::COMMITTED
            || reg.released_seats & (1 << seat) != 0
            || pqtlsn_sol_wire::jorts::verify(&pqtlsn_crypto::keccak::Keccak256, &pk, &rel.digest(&pqtlsn_crypto::keccak::Keccak256), sig).is_none()
        {
            return Err(MpcError::Refused("the program refused the release"));
        }
        let b = accounts.get_mut(request).expect("read above");
        let m = (reg.released_seats | 1 << seat).to_le_bytes();
        b[request::RELEASED_SEATS..request::RELEASED_SEATS + 4].copy_from_slice(&m);
        self.releases.lock().unwrap().push((*request, seat, *share, sig.to_vec()));
        Ok(())
    }
}

/// One JSON-RPC endpoint a seat reads: plain HTTP to a loopback address (a validator on the seat's
/// own host), or HTTPS (`https://host[:port][/path]`) through pqtlsn's own TLS 1.3 client
/// ([`crate::clear::ClearEngine`]: `X25519MLKEM768`, `TLS_CHACHA20_POLY1305_SHA256`, the
/// certificate checked under the Mozilla roots). Plain HTTP to anything else is refused: any
/// party on the path would be a lying RPC (sol-review-3 L1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// `host:port` with `host` one of `127.0.0.1`, `[::1]`, `localhost`.
    Loopback(String),
    Https {
        host: String,
        port: u16,
        path: String,
    },
}

impl Endpoint {
    /// The host this endpoint reaches: every loopback endpoint is this machine.
    #[must_use]
    pub fn host(&self) -> String {
        match self {
            Self::Loopback(_) => "this host".to_string(),
            Self::Https { host, .. } => host.to_ascii_lowercase(),
        }
    }

    /// `https://host[:port][/path]`, or a loopback `host:port` (optionally `http://`).
    pub fn parse(s: &str) -> Result<Self> {
        let bad = MpcError::Refused("an RPC endpoint is https://host[:port][/path] or a loopback host:port");
        if let Some(rest) = s.strip_prefix("https://") {
            let (authority, path) = rest.split_once('/').map_or((rest, "/".to_string()), |(a, p)| (a, format!("/{p}")));
            let (host, port) = match authority.rsplit_once(':') {
                Some((h, p)) => (h, p.parse().map_err(|_| bad)?),
                None => (authority, 443),
            };
            if host.is_empty() {
                return Err(MpcError::Refused("an RPC endpoint names no host"));
            }
            return Ok(Self::Https { host: host.to_string(), port, path });
        }
        let rest = s.strip_prefix("http://").unwrap_or(s).trim_end_matches('/');
        let host = rest.rsplit_once(':').map(|(h, _)| h).ok_or(bad)?;
        if !matches!(host, "127.0.0.1" | "[::1]" | "localhost") {
            return Err(MpcError::Refused("plain HTTP is for a validator on this host only; use https:// for any other RPC"));
        }
        Ok(Self::Loopback(rest.to_string()))
    }

    fn call(&self, body: &str) -> Result<String> {
        let text = match self {
            Self::Loopback(addr) => {
                use std::io::{Read, Write};
                let io = |_| MpcError::Protocol("validator RPC");
                let mut s = std::net::TcpStream::connect(addr).map_err(io)?;
                s.set_read_timeout(Some(Duration::from_secs(20))).map_err(io)?;
                let req = format!(
                    "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(req.as_bytes()).map_err(io)?;
                let mut out = Vec::new();
                s.read_to_end(&mut out).map_err(io)?;
                out
            }
            Self::Https { host, port, path } => {
                use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
                let io = |_| MpcError::Protocol("validator RPC");
                let headers = [("Content-Type".to_string(), "application/json".to_string())];
                let request = pqtlsn_tls::http::build_post_request(host, path, &headers, body.as_bytes())
                    .map_err(|_| MpcError::Refused("the RPC request is outside the HTTP grammar"))?;
                let policy = pqtlsn_tls::flight::FlightPolicy::web(host.as_str(), crate::quorum::unix_now());
                let mut engine = crate::clear::ClearEngine::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, policy);
                let mut stream = std::net::TcpStream::connect((host.as_str(), *port)).map_err(io)?;
                stream.set_read_timeout(Some(Duration::from_secs(20))).map_err(io)?;
                crate::notarize::notarize(&mut engine, &mut stream, host, &request, &[], crate::notarize::Timing::default())?.response_plaintext
            }
        };
        let text = String::from_utf8(text).map_err(|_| MpcError::Malformed("validator RPC response"))?;
        let (head, body) = text.split_once("\r\n\r\n").ok_or(MpcError::Malformed("validator RPC response"))?;
        if !head.starts_with("HTTP/1.1 200") {
            return Err(MpcError::Protocol("validator RPC status"));
        }
        if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            return dechunk(body).ok_or(MpcError::Malformed("validator RPC chunking"));
        }
        Ok(body.to_string())
    }
}

/// A [`ChainView`] over validators' JSON-RPC (`getAccountInfo` and `getSlot` at `finalized`): at
/// least two distinct [`Endpoint`]s the seat's operator chooses, every account read the same from
/// all of them, so one lying or intercepted RPC cannot make a seat sign and journal a release for
/// a commitment that is not the chain's (sol-review-3 L1; plan attack A9). Account addresses are
/// base58, account data base64, both decoded here.
pub struct RpcChain {
    pub cluster: Cluster,
    endpoints: Vec<Endpoint>,
    /// Set once the endpoints agreed that their cluster's genesis hash is [`Cluster::genesis`].
    genesis_checked: OnceLock<()>,
}

/// Rounds an [`RpcChain`] read is retried while its endpoints disagree (they may be a slot or two
/// apart at finalized commitment), 400 ms apart.
pub const AGREE_TRIES: usize = 6;

impl RpcChain {
    /// At least two endpoints ([`Endpoint::parse`]) on distinct hosts: two paths or ports of one
    /// host, or `127.0.0.1` and `localhost`, are one source, and one source is what the second
    /// endpoint is there to check. (Two names of one machine are not detected; the operator names
    /// independent providers.) Before the first read, the endpoints must agree that their cluster
    /// is the one `cluster.genesis` names.
    pub fn new(cluster: Cluster, endpoints: &[&str]) -> Result<Self> {
        let endpoints = endpoints.iter().map(|e| Endpoint::parse(e.trim())).collect::<Result<Vec<_>>>()?;
        if endpoints.len() < 2 || (1..endpoints.len()).any(|i| endpoints[..i].iter().any(|e| e.host() == endpoints[i].host())) {
            return Err(MpcError::Refused("a seat reads the chain from at least two RPC endpoints on distinct hosts"));
        }
        Ok(Self { cluster, endpoints, genesis_checked: OnceLock::new() })
    }

    /// The endpoints serve the cluster this view was made for: checked once, before any read.
    fn on_cluster(&self) -> Result<()> {
        if self.genesis_checked.get().is_some() {
            return Ok(());
        }
        if self.agree(Endpoint::genesis_hash)? != self.cluster.genesis {
            return Err(MpcError::Refused("the RPC endpoints serve another cluster (its genesis hash is not the one configured)"));
        }
        let _ = self.genesis_checked.set(());
        Ok(())
    }

    #[must_use]
    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    /// `read` from every endpoint until all give the same value.
    fn agree<T: PartialEq>(&self, read: impl Fn(&Endpoint) -> Result<T>) -> Result<T> {
        for round in 0..AGREE_TRIES {
            let mut got = self.endpoints.iter().map(&read).collect::<Result<Vec<T>>>()?;
            if got.windows(2).all(|w| w[0] == w[1]) {
                return Ok(got.swap_remove(0));
            }
            if round + 1 < AGREE_TRIES {
                std::thread::sleep(Duration::from_millis(400));
            }
        }
        Err(MpcError::Refused("the RPC endpoints disagree about the finalized chain"))
    }
}

/// `SlotHashes` data with the entries every one of `all` holds, newest first; `None` if one is
/// malformed, they share no slot, or two give one slot different hashes.
fn common_slot_hashes(all: &[Vec<u8>]) -> Option<Vec<u8>> {
    use pqtlsn_sol_wire::slots::entries;
    let first: Vec<(u64, [u8; 32])> = entries(all.first()?)?.collect();
    let mut keep = Vec::new();
    for (slot, hash) in first {
        let mut everywhere = true;
        for other in &all[1..] {
            match entries(other)?.find(|(s, _)| *s == slot) {
                Some((_, h)) if h != hash => return None,
                Some(_) => {}
                None => everywhere = false,
            }
        }
        if everywhere {
            keep.push((slot, hash));
        }
    }
    if keep.is_empty() {
        return None;
    }
    let mut out = (keep.len() as u64).to_le_bytes().to_vec();
    for (slot, hash) in keep {
        out.extend_from_slice(&slot.to_le_bytes());
        out.extend_from_slice(&hash);
    }
    Some(out)
}

fn dechunk(mut b: &str) -> Option<String> {
    let mut out = String::new();
    loop {
        let (size, rest) = b.split_once("\r\n")?;
        let n = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        if n == 0 {
            return Some(out);
        }
        out.push_str(rest.get(..n)?);
        b = rest.get(n + 2..)?;
    }
}

/// The value of the first `"key":` in `json` that is a string, or a number; enough for the two
/// fixed responses read here.
fn json_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let i = json.find(&format!("\"{key}\":"))? + key.len() + 3;
    let rest = json[i..].trim_start();
    if let Some(s) = rest.strip_prefix('"') {
        return Some(&s[..s.find('"')?]);
    }
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// `Sysvar1111111111111111111111111111111111111`, the owner of every sysvar account.
const SYSVAR_OWNER: [u8; 32] =
    [6, 167, 213, 23, 24, 117, 247, 41, 199, 61, 147, 64, 143, 33, 97, 32, 6, 126, 216, 140, 118, 224, 140, 40, 127, 193, 148, 96, 0, 0, 0, 0];

impl Endpoint {
    /// The data of `address` at finalized commitment if it exists and `owner` owns it.
    fn owned_by(&self, address: &[u8; 32], owner: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["{}",{{"encoding":"base64","commitment":"finalized"}}]}}"#,
            base58(address)
        );
        let resp = self.call(&body)?;
        if resp.contains(r#""value":null"#) {
            return Ok(None);
        }
        let got = json_field(&resp, "owner").ok_or(MpcError::Malformed("validator RPC account"))?;
        if got != base58(owner) {
            return Ok(None);
        }
        // `"data":["<base64>","base64"]`
        let i = resp.find(r#""data":[""#).ok_or(MpcError::Malformed("validator RPC account data"))? + 9;
        let end = resp[i..].find('"').ok_or(MpcError::Malformed("validator RPC account data"))?;
        base64_decode(&resp[i..i + end]).map(Some).ok_or(MpcError::Malformed("validator RPC base64"))
    }

    fn finalized_slot(&self) -> Result<u64> {
        let resp = self.call(r#"{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[{"commitment":"finalized"}]}"#)?;
        json_field(&resp, "result").and_then(|s| s.parse().ok()).ok_or(MpcError::Malformed("validator RPC slot"))
    }

    fn genesis_hash(&self) -> Result<[u8; 32]> {
        let resp = self.call(r#"{"jsonrpc":"2.0","id":1,"method":"getGenesisHash"}"#)?;
        json_field(&resp, "result").and_then(base58_decode).and_then(|v| v.try_into().ok()).ok_or(MpcError::Malformed("validator RPC genesis hash"))
    }
}

impl RpcChain {
    /// The genesis hash every endpoint reports (`getGenesisHash`), for an operator that names only
    /// the endpoints. A seat that must not trust its RPCs for the cluster pins it instead.
    pub fn genesis_hash(endpoints: &[&str]) -> Result<[u8; 32]> {
        Self::new(Cluster::default(), endpoints)?.agree(Endpoint::genesis_hash)
    }
}

impl ChainView for RpcChain {
    fn cluster(&self) -> Cluster {
        self.cluster
    }

    fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.on_cluster()?;
        self.agree(|e| e.owned_by(address, &self.cluster.program_id))
    }

    fn slot_hashes(&self) -> Result<Vec<u8>> {
        self.on_cluster()?;
        // The newest entries move with each slot; what is read from them (one slot's hash) must
        // be the same everywhere, so the endpoints agree on the hashes of the slots they share.
        let all = self.endpoints.iter().map(|e| e.owned_by(&pqtlsn_sol_wire::slots::ID, &SYSVAR_OWNER)).collect::<Result<Vec<_>>>()?;
        let all: Vec<Vec<u8>> = all.into_iter().map(|d| d.ok_or(MpcError::Malformed("validator RPC: no SlotHashes"))).collect::<Result<_>>()?;
        common_slot_hashes(&all).ok_or(MpcError::Refused("the RPC endpoints disagree about a slot's hash"))
    }

    /// The lowest finalized slot the endpoints report.
    fn finalized_slot(&self) -> Result<u64> {
        self.on_cluster()?;
        self.endpoints
            .iter()
            .map(Endpoint::finalized_slot)
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .min()
            .ok_or(MpcError::Protocol("no RPC endpoint"))
    }
}

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58 (Bitcoin alphabet), as Solana writes addresses.
#[must_use]
pub fn base58(b: &[u8]) -> String {
    let zeros = b.iter().take_while(|x| **x == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &x in &b[zeros..] {
        let mut carry = u32::from(x);
        for d in &mut digits {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    std::iter::repeat_n('1', zeros).chain(digits.iter().rev().map(|d| B58[usize::from(*d)] as char)).collect()
}

/// The inverse of [`base58`]; `None` on a character outside the alphabet.
#[must_use]
pub fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let zeros = s.bytes().take_while(|c| *c == b'1').count();
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.bytes().skip(zeros) {
        let mut carry = B58.iter().position(|x| *x == c)? as u32;
        for b in &mut bytes {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    Some(std::iter::repeat_n(0, zeros).chain(bytes.into_iter().rev()).collect())
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut acc = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c)? << (18 - 6 * i);
        }
        let n = chunk.len().checked_sub(1)?;
        out.extend_from_slice(&acc.to_be_bytes()[1..1 + n]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// sol-review-3 L1: plain HTTP only to this host, at least two distinct endpoints, and the
    /// slot hashes the endpoints share must agree.
    #[test]
    fn rpc_endpoints_are_loopback_or_https_and_at_least_two() {
        assert_eq!(Endpoint::parse("127.0.0.1:8899").unwrap(), Endpoint::Loopback("127.0.0.1:8899".into()));
        assert_eq!(Endpoint::parse("http://localhost:8899/").unwrap(), Endpoint::Loopback("localhost:8899".into()));
        assert_eq!(
            Endpoint::parse("https://rpc.example.com/v1").unwrap(),
            Endpoint::Https { host: "rpc.example.com".into(), port: 443, path: "/v1".into() }
        );
        assert!(Endpoint::parse("10.0.0.5:8899").is_err(), "plain HTTP off this host");
        assert!(Endpoint::parse("http://rpc.example.com:8899").is_err());
        let c = Cluster::default();
        assert!(RpcChain::new(c, &["127.0.0.1:8899"]).is_err(), "one source");
        assert!(RpcChain::new(c, &["127.0.0.1:8899", "127.0.0.1:8899"]).is_err(), "the same source twice");
        assert!(RpcChain::new(c, &["127.0.0.1:8899", "localhost:8900"]).is_err(), "two loopback validators: one host");
        assert!(RpcChain::new(c, &["https://rpc.example.com/a", "https://RPC.example.com:8443/b"]).is_err(), "one host, two paths");
        assert!(RpcChain::new(c, &["127.0.0.1:8899", "https://rpc.example.com"]).is_ok());
        assert!(RpcChain::new(c, &["https://rpc.example.com", "https://rpc.example.org"]).is_ok());
        let sh = |e: &[(u64, u8)]| {
            let mut d = (e.len() as u64).to_le_bytes().to_vec();
            for (s, h) in e {
                d.extend_from_slice(&s.to_le_bytes());
                d.extend_from_slice(&[*h; 32]);
            }
            d
        };
        let common = common_slot_hashes(&[sh(&[(12, 3), (11, 2), (10, 1)]), sh(&[(11, 2), (10, 1), (9, 0)])]).unwrap();
        assert_eq!(common, sh(&[(11, 2), (10, 1)]));
        assert_eq!(common_slot_hashes(&[sh(&[(11, 2), (10, 1)]), sh(&[(11, 7), (10, 1)])]), None, "a slot with two hashes");
        assert_eq!(common_slot_hashes(&[sh(&[(11, 2)]), sh(&[(10, 1)])]), None, "nothing shared");
    }

    /// Validators on loopback answering `getGenesisHash` with `genesis`, `getSlot` with 100 and
    /// every account as absent; their two addresses.
    fn fake_validators(genesis: [u8; 32]) -> [String; 2] {
        use std::io::{Read, Write};
        core::array::from_fn(|_| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap().to_string();
            std::thread::spawn(move || {
                for mut s in l.incoming().flatten() {
                    let mut req = Vec::new();
                    let mut b = [0u8; 4096];
                    while !String::from_utf8_lossy(&req).contains("\"jsonrpc\"") || !req.ends_with(b"}") {
                        match s.read(&mut b) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => req.extend_from_slice(&b[..n]),
                        }
                    }
                    let req = String::from_utf8_lossy(&req);
                    let body = if req.contains("getGenesisHash") {
                        format!(r#"{{"jsonrpc":"2.0","result":"{}","id":1}}"#, base58(&genesis))
                    } else if req.contains("getSlot") {
                        r#"{"jsonrpc":"2.0","result":100,"id":1}"#.to_string()
                    } else {
                        r#"{"jsonrpc":"2.0","result":{"context":{"slot":100},"value":null},"id":1}"#.to_string()
                    };
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                }
            });
            addr
        })
    }

    /// A view pinned to one cluster reads nothing from endpoints that serve another, however
    /// well they agree with each other.
    #[test]
    fn rpc_endpoints_of_another_cluster_are_refused() {
        let [a, b] = fake_validators([3; 32]);
        // Two loopback validators are one host, which `new` refuses; built directly here to reach
        // the genesis check over real HTTP.
        let view = |genesis: [u8; 32]| RpcChain {
            cluster: Cluster { program_id: [1; 32], genesis },
            endpoints: vec![Endpoint::Loopback(a.clone()), Endpoint::Loopback(b.clone())],
            genesis_checked: OnceLock::new(),
        };
        let ours = view([3; 32]);
        assert_eq!(ours.finalized_slot().unwrap(), 100);
        assert_eq!(ours.account(&[2; 32]).unwrap(), None);
        let other = view([4; 32]);
        assert!(other.finalized_slot().is_err() && other.account(&[2; 32]).is_err() && other.slot_hashes().is_err());
    }

    /// A seat's release that the chain does not show at finalized commitment (confirmed on a
    /// dropped fork, or lost) is posted again, the same signature, until it does; a release that
    /// never finalizes is not taken for posted once its window closes.
    #[test]
    fn a_release_is_posted_again_until_it_is_finalized() {
        struct Lossy<'a> {
            chain: &'a FakeChain,
            drop_first: usize,
            posts: Mutex<Vec<Vec<u8>>>,
        }
        impl Releaser for Lossy<'_> {
            fn release(&self, request: &[u8; 32], seat: u8, share: &[u8; 32], sig: &[u8]) -> Result<()> {
                let mut p = self.posts.lock().unwrap();
                p.push(sig.to_vec());
                if p.len() > self.drop_first {
                    self.chain.release(request, seat, share, sig)
                } else {
                    Ok(())
                }
            }
        }
        let key = pqtlsn_crypto::jorts::JortsKey::generate([5; 32], [6; 20]);
        let chain = FakeChain::default();
        chain.add_seat_set([9; 32], &[([8; 32], key.public_key())]);
        let (acct, sub) = ([1; 32], [2; 32]);
        chain.register(acct, sub, 1_000, [0; 32]);
        assert!(chain.post_commitment(&acct, &sub, &[7; 32], &[4; 32], 1, &[0; 32]));
        let rel = pqtlsn_sol_wire::release::SeatRelease {
            program_id: chain.cluster.program_id,
            request: acct,
            statement_digest: [7; 32],
            resp_commit: [4; 32],
            n_records: 1,
            seat: 0,
            share: [5; 32],
        };
        let sig = key.sign(3, &rel.digest(&pqtlsn_crypto::keccak::Keccak256), &[3; 20]).unwrap();
        let fast = Duration::from_millis(1);
        let lossy = Lossy { chain: &chain, drop_first: 2, posts: Mutex::new(Vec::new()) };
        post_until_finalized(&chain, &lossy, &acct, 0, &[5; 32], &sig, 1_000, fast, Duration::from_millis(5), Duration::from_secs(10)).unwrap();
        let posts = lossy.posts.lock().unwrap();
        assert_eq!(posts.len(), 3, "posted until the finalized account showed it");
        assert!(posts.iter().all(|p| *p == sig), "the same journaled signature each time");
        // Never lands: refused once the finalized slot is past the release window.
        let chain = FakeChain::default();
        chain.add_seat_set([9; 32], &[([8; 32], key.public_key())]);
        chain.register(acct, sub, 1_000, [0; 32]);
        assert!(chain.post_commitment(&acct, &sub, &[7; 32], &[4; 32], 1, &[0; 32]));
        *chain.slot.lock().unwrap() = 1_001;
        let never = Lossy { chain: &chain, drop_first: usize::MAX, posts: Mutex::new(Vec::new()) };
        assert!(post_until_finalized(&chain, &never, &acct, 0, &[5; 32], &sig, 1_000, fast, fast, Duration::from_secs(10)).is_err());
    }

    #[test]
    fn base58_and_base64() {
        // The system program and a known key.
        assert_eq!(base58(&[0; 32]), "11111111111111111111111111111111");
        let token22 = base58_decode("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb").unwrap();
        assert_eq!(token22.len(), 32);
        assert_eq!(base58(&token22), "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
        assert_eq!(base58(&SYSVAR_OWNER), "Sysvar1111111111111111111111111111111111111");
        assert_eq!(base58(&pqtlsn_sol_wire::slots::ID), "SysvarS1otHashes111111111111111111111111111");
        assert_eq!(base64_decode("aGVsbG8gd29ybGQ=").unwrap(), b"hello world");
        assert_eq!(base64_decode("YWI=").unwrap(), b"ab");
        assert_eq!(json_field(r#"{"result":12345,"id":1}"#, "result"), Some("12345"));
        assert_eq!(dechunk("5\r\nhello\r\n0\r\n\r\n").as_deref(), Some("hello"));
    }

    /// The session's slot: in the claim window and in `SlotHashes` with its hash, or refused.
    #[test]
    fn the_session_slot_is_after_the_claim_and_the_chains() {
        let chain = FakeChain::default();
        chain.register([1; 32], [2; 32], 200, [0; 32]);
        let mut b = chain.accounts.lock().unwrap().get(&[1; 32]).unwrap().clone();
        b[request::CLAIM_SLOT..request::CLAIM_SLOT + 8].copy_from_slice(&50u64.to_le_bytes());
        b[request::CLAIM_WINDOW..request::CLAIM_WINDOW + 8].copy_from_slice(&100u64.to_le_bytes());
        let reg = Registration::read(&b).unwrap();
        let (h49, h60, h151) = (chain.add_slot(49), chain.add_slot(60), chain.add_slot(151));
        assert!(check_slot(&chain, &reg, 60, &h60).is_ok());
        assert!(check_slot(&chain, &reg, 49, &h49).is_err(), "before the claim (a session run earlier)");
        assert!(check_slot(&chain, &reg, 151, &h151).is_err(), "after the claim window");
        assert!(check_slot(&chain, &reg, 60, &h49).is_err(), "another slot's hash");
        assert!(check_slot(&chain, &reg, 61, &[0; 32]).is_err(), "a slot the chain does not hold");
    }

    /// The live run's race: a prover started the moment the claim finalized found only slots older
    /// than the claim in `SlotHashes`. It waits for one in the claim window, names the newest
    /// there, and is refused once the window is past or the timeout elapses.
    #[test]
    fn the_prover_names_a_slot_only_once_the_chain_holds_one_after_the_claim() {
        let chain = std::sync::Arc::new(FakeChain::default());
        chain.register([1; 32], [2; 32], 400, [0; 32]);
        {
            let mut accounts = chain.accounts.lock().unwrap();
            let b = accounts.get_mut(&[1; 32]).unwrap();
            b[request::CLAIM_SLOT..request::CLAIM_SLOT + 8].copy_from_slice(&50u64.to_le_bytes());
            b[request::CLAIM_WINDOW..request::CLAIM_WINDOW + 8].copy_from_slice(&100u64.to_le_bytes());
        }
        let reg = Registration::read(&chain.account(&[1; 32]).unwrap().unwrap()).unwrap();
        chain.add_slot(48);
        let h49 = chain.add_slot(49);
        let (poll, short) = (Duration::from_millis(1), Duration::from_millis(30));
        // What the prover named before: the newest entry, older than the claim; every seat refuses it.
        assert!(check_slot(&*chain, &reg, 49, &h49).is_err());
        assert!(session_slot(&*chain, &[1; 32], poll, short).is_err(), "nothing after the claim yet");
        let feeder = {
            let chain = chain.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                chain.add_slot(50)
            })
        };
        let (slot, hash) = session_slot(&*chain, &[1; 32], poll, Duration::from_secs(10)).unwrap();
        assert_eq!((slot, hash), (50, feeder.join().unwrap()), "the claim's own slot, once the sysvar holds it");
        assert!(check_slot(&*chain, &reg, slot, &hash).is_ok(), "a slot every seat accepts");
        let h120 = chain.add_slot(120);
        assert_eq!(session_slot(&*chain, &[1; 32], poll, short).unwrap(), (120, h120), "the newest in the window");
        chain.add_slot(151);
        assert_eq!(session_slot(&*chain, &[1; 32], poll, short).unwrap(), (120, h120), "not one past the window");
        chain.slot_hashes.lock().unwrap().retain(|(s, _)| *s > 150);
        assert!(session_slot(&*chain, &[1; 32], poll, short).is_err(), "the window is past");
        chain.accounts.lock().unwrap().get_mut(&[1; 32]).unwrap()[request::STATE] = request::COMMITTED;
        chain.add_slot(60);
        assert!(session_slot(&*chain, &[1; 32], poll, short).is_err(), "not a claimed request");
    }

    /// The digest a seat computes of the request it checked is the one the program recomputes from
    /// the template's bytes a request account stores (design row 6).
    #[test]
    fn the_seats_template_digest_is_the_programs() {
        use pqtlsn_tls::request::{encode_template, template_digest};
        for (text, private) in [(&b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"[..], vec![]), (b"GET /?k=0000 HTTP/1.1\r\n\r\n", vec![8..12])] {
            let enc = encode_template(text, &private);
            assert_eq!(template_digest(&enc), pqtlsn_sol_wire::digest::template_digest(&pqtlsn_crypto::keccak::Keccak256, &enc));
        }
    }

    #[test]
    fn registration_and_commitment_rules() {
        let chain = FakeChain::default();
        *chain.slot.lock().unwrap() = 100;
        let (acct, sub) = ([1; 32], [2; 32]);
        assert!(check_registered(&chain, &acct).is_err(), "unregistered");
        chain.register(acct, sub, 200, [0; 32]);
        assert!(check_registered(&chain, &acct).is_ok());
        chain.register([3; 32], sub, 100, [0; 32]);
        assert!(check_registered(&chain, &[3; 32]).is_err(), "past its deadline");
        let fast = Duration::from_millis(1);
        // A10: a junk commitment by anyone but the submitter does not land.
        assert!(!chain.post(&acct, &[9; 32], &[7; 32]));
        assert!(wait_committed(&chain, &acct, &[7; 32], fast, Duration::from_millis(20)).is_err());
        // A8: posted but never finalized: no release.
        *chain.never_finalize.lock().unwrap() = true;
        assert!(chain.post(&acct, &sub, &[7; 32]));
        assert!(wait_committed(&chain, &acct, &[7; 32], fast, Duration::from_millis(20)).is_err());
        *chain.never_finalize.lock().unwrap() = false;
        assert!(chain.post(&acct, &sub, &[7; 32]));
        assert!(wait_committed(&chain, &acct, &[7; 32], fast, Duration::from_millis(20)).is_ok());
        // Another statement than the seat's own: refused at once.
        assert!(wait_committed(&chain, &acct, &[8; 32], fast, Duration::from_secs(5)).is_err());
    }
}
