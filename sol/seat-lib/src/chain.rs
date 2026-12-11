//! Chain-ordered release (the notary's deferred release, [`pqtlsn_wire::table::Release::Deferred`]):
//! the session's one seat releases its masked secret `SATS_0 xor pad` only after it sees, on a
//! Solana cluster, the response commitment the session's submitter sealed for the session's request
//! account. The chain witnesses the order, so the seat never sees, relays or vouches for the
//! response, and a Solana program opens it itself from the revealed secret.
//!
//! The session's context ([`pqtlsn_mpc::session::Config::context`]) is
//! [`pqtlsn_sol_wire::context::context`] of the program, the cluster's genesis, the request
//! account and its submitter ([`session_context`]); the prover's admission block names the request
//! account and carries the submitter's signature on the session id
//! ([`pqtlsn_sol_wire::context::Admission`]).
//!
//! A seat reads the chain through [`ChainView`]: tests use [`FakeChain`]; a daemon uses
//! [`RpcChain`], a JSON-RPC client of the endpoints the seat's operator chooses (each a validator
//! on its own host, or HTTPS), every read the same from all of them, at `finalized` commitment:
//! a seat releases only over a commitment the cluster has finalized, on every cluster, so what is
//! tested locally is what mainnet runs.
//!
//! **What the chain view is to a seat.** A chain-ordered session has one seat
//! (`Config::check`). The seat fixes nothing on the prover's side by releasing: it reads
//! `(D, R, n)` and only then reveals, and it releases at most once per `(request account, D)`
//! ([`crate::jorts::JortsSeat::release`]). So the view is a liveness input: a view that lies
//! makes the seat release early over an `R` that never lands, and the prover, which then learns
//! the secret, finds no seat that will release over another `R`. From how many endpoints the seat
//! reads is its operator's choice ([`RpcChain`]); the commitment is not.
//!
//! What a seat requires, and which attack of the plan each check answers:
//!
//! * before it runs a session for request account `A` ([`check_registered`]): `A` is a request
//!   account of the program the seat watches, claimed by its submitter, before its deadline, and
//!   the session's context is the hash of this seat's program and genesis, `A` and `A`'s submitter
//!   ([`session_context`]), whose signature on the session id the prover showed;
//! * the configuration (`Config::check`): the authenticated engine, or the two-party
//!   garble-then-prove engine, with the key exchange shared; the request joint, sent by the prover
//!   (A1, A3); a session sol-pqtlsn's table serves for the request's policy and this seat's kind
//!   ([`pqtlsn_sol_wire::policy`]);
//! * at signing: exactly one request record (A3), the statement signs the context above;
//! * before signing and releasing ([`wait_committed`]): the account holds the digest of the very
//!   statement this seat accepted, which only the submitter could have posted (A10; the program
//!   checks the signer), before the deadline;
//! * the request's seat holds this seat's own Jorts key and its own owner ([`check_seat`]), so a
//!   requester cannot name a seat that pays the seat fee to itself;
//! * the release ([`pqtlsn_sol_wire::release::SeatRelease`]) is signed over the response
//!   commitment and record count the seat read itself, and posted by the seat ([`Releaser`]), once
//!   per request account and statement ([`crate::jorts::JortsSeat`]): a signature for one
//!   commitment opens no other.
//!
//! Under the garble-then-prove engine the notary opens its inputs and checks the proof only after
//! that, and signs only if the proof verifies: records fabricated after a peek get no signature.

use crate::release_key::ReleaseKey;
use pqtlsn_crypto::platform::{sleep, Duration, Instant};
use pqtlsn_mpc::error::{MpcError, Result};
use pqtlsn_mpc::release::{Admission, DeferredProver, DeferredSeat, SeatHold, Verdict};
use pqtlsn_sol_wire::account::request;
use pqtlsn_sol_wire::context::SUBMITTER_DOMAIN;
use pqtlsn_sol_wire::policy::{self, SeatKind};
use pqtlsn_wire::statement::SHARED_LEN as STATEMENT_LEN;
#[cfg(any(test, feature = "test-chain"))]
use std::collections::HashMap;
#[cfg(any(test, feature = "test-chain"))]
use std::sync::Mutex;
use std::sync::{Arc, OnceLock};

/// The program and cluster a party watches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cluster {
    pub program_id: [u8; 32],
    pub genesis: [u8; 32],
}

/// The commitment a client's own reads (`pqtlsn-sol`'s, through [`RpcChain::call`]) and its sender
/// ([`crate::soltx`]) wait for. A [`ChainView`] has no such choice: it reads at `finalized`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Commitment {
    Finalized,
    /// Earlier, for a client that sends and reads its own transactions back.
    Confirmed,
}

impl Commitment {
    /// The commitment's name in JSON-RPC.
    #[must_use]
    pub const fn rpc(self) -> &'static str {
        match self {
            Self::Finalized => "finalized",
            Self::Confirmed => "confirmed",
        }
    }
}

/// What a seat reads from the chain, every answer at `finalized` commitment (a seat releases only
/// over a commitment the cluster finalized).
pub trait ChainView: Send + Sync {
    /// The program whose request accounts this party reads, and the cluster's genesis hash (the
    /// operator's configuration, not the chain's answer).
    fn cluster(&self) -> Cluster;
    /// The data of `address` if it exists and the program owns it.
    fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>>;
    /// The owner of `address` if any account is there, whoever owns it: why [`Self::account`]
    /// found nothing.
    fn owner(&self, address: &[u8; 32]) -> Result<Option<[u8; 32]>>;
    /// The last finalized slot.
    fn slot(&self) -> Result<u64>;
}

/// The session context of request account `request` of the program and cluster `cluster`, whose
/// submitter is the Solana key `submitter`: [`pqtlsn_sol_wire::context::context`], what
/// `Config::context` is for a session for the request and what `Commit` requires the statement to
/// sign.
#[must_use]
pub fn session_context(cluster: &Cluster, request: &[u8; 32], submitter: &[u8; 32]) -> [u8; 32] {
    pqtlsn_sol_wire::context::context(&pqtlsn_crypto::keccak::Keccak256, &cluster.program_id, &cluster.genesis, request, submitter)
}

/// The Solana address (Ed25519 public key) of the secret seed `seed`.
#[must_use]
pub fn solana_address(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// How the prover gets its commitment on-chain: as the submitter of request account `request`,
/// post `Commit` (the statement, kind 2), write `records` (the response as received, whose
/// [`pqtlsn_mpc::quorum::deferred_response_commitment`] is `resp_commit`) into the request's buffer
/// and post `Seal` with `pad` and `salt`, which open the statement's
/// [`pqtlsn_mpc::quorum::pad_commitment`]; return once the sealed commitment is seen.
///
/// # Seam contract: prover to chain
///
/// *The prover guarantees:* the statement it commits is the one its seat accepted, for a session
/// sol-pqtlsn's table has for the request's policy ([`policy::serve`], checked before it dialed);
/// the buffer it seals is the response records as received; the pad and salt open the statement's
/// pad commitment.
///
/// *The program assumes none of it:* at `Commit` it checks that the statement is kind 2, signs
/// the context of this program, the seat's genesis, the request and its submitter
/// ([`session_context`]), names the request's server and template, describes a session
/// [`policy::serve`] takes for the request's policy, and is recent; `Seal` takes only the buffer
/// whose commitment it is given.
///
/// *A breach is caught by* `sol/client/tests/matrix.rs`: `run` drives this trait onto the real
/// program for every supported policy (`CreateBuffer` with `Commit`, the writes, `Seal`), after
/// which the receipt verifies against the account; `backstop` sends the statement of each
/// refused session and requires `Commit` to refuse it, the request left claimed with no buffer.
pub trait Committer: Send + Sync {
    fn commit(
        &self,
        request: &[u8; 32],
        statement: &[u8; STATEMENT_LEN],
        resp_commit: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> Result<()>;
}

/// How a seat posts its release: `Release { masked, sig }` for request account `request`,
/// returning once the transaction is confirmed (the program checks everything; a release that does
/// not land is retried with the very same signature, [`crate::jorts::JortsSeat::release`]).
///
/// # Seam contract: seat to chain
///
/// *The seat guarantees:* one release per request account and statement
/// ([`crate::jorts::JortsSeat`]), signed over the commitment it read itself after
/// [`wait_committed`] showed the digest of the statement it accepted, and posted by itself.
///
/// *It assumes of its view of the chain:* liveness only. A view that lies makes it release early
/// over a commitment that never lands; no signature of it opens another one.
///
/// *The program guarantees the seat:* a release counts only with its Jorts signature over the
/// stored commitment, and `Settle` pays the seat fee for it.
///
/// *A breach is caught by* `sol/client/tests/matrix.rs` `run`: for every supported policy the
/// session's release lands on the real program (one `release`), the account then holds the
/// session's statement digest in RELEASED, and `Settle` pays the seat exactly its fee.
pub trait Releaser: Send + Sync {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], sig: &[u8]) -> Result<()>;
}

/// The fields of a request account a seat reads ([`pqtlsn_sol_wire::account::request`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub state: u8,
    /// The escrow was paid out: nothing more is taken, a release included.
    pub settled: bool,
    /// The request's seat ([`pqtlsn_sol_wire::account::seat`]).
    pub seat: [u8; 32],
    pub submitter: [u8; 32],
    pub template: [u8; 32],
    pub statement_digest: [u8; 32],
    pub resp_commit: [u8; 32],
    pub n_records: u32,
    pub deadline_slot: u64,
    pub commit_slot: u64,
    /// How the request may be sent ([`request::REQUEST_SHAPE`]) and how many queries it asks
    /// ([`request::N_QUERIES`]): the requester's policy, which [`Registration::allows`] applies to
    /// a configuration.
    pub shape: u8,
    pub n_queries: u8,
    /// What the escrow pays the seat for its release ([`request::SEAT_FEE`], DREGG base units).
    pub seat_fee: u64,
    /// The response check the request demands ([`request::CHECK`]): a session for it must run at
    /// least that check ([`Registration::allows`]), and a committed record it refuses is FAULTED.
    pub check: u8,
    /// Who commits ([`request::MODE`]) and when the prover is paid ([`request::PROVER_PAY`]): the
    /// rest of the policy ([`Registration::policy`]).
    pub mode: u8,
    pub prover_pay: u8,
}

/// The verdict a seat sends, and the reason both sides give, for a request account whose policy
/// bytes no axis of the table of combinations has (an account of another build of the program).
pub const UNKNOWN_POLICY: (&str, &str) = ("UnknownPolicy", "the request account holds a policy this build does not know");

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
            seat: at(b, request::SEAT)?,
            submitter: at(b, request::SUBMITTER)?,
            template: at(b, request::TEMPLATE)?,
            statement_digest: at(b, request::STATEMENT_DIGEST)?,
            resp_commit: at(b, request::RESP_COMMIT)?,
            n_records: u32::from_le_bytes(at(b, request::N_RECORDS)?),
            deadline_slot: u64::from_le_bytes(at(b, request::DEADLINE_SLOT)?),
            commit_slot: u64::from_le_bytes(at(b, request::COMMIT_SLOT)?),
            shape: *b.get(request::REQUEST_SHAPE)?,
            n_queries: *b.get(request::N_QUERIES)?,
            seat_fee: u64::from_le_bytes(at(b, request::SEAT_FEE)?),
            check: request::check(b)?,
            mode: *b.get(request::MODE)?,
            prover_pay: request::prover_pay(b)?,
        })
    }

    /// The request's policy on the axes of sol-pqtlsn's table ([`policy::Request`]); `None` for
    /// bytes no axis has, or a number of queries the program never takes.
    #[must_use]
    pub fn policy(&self) -> Option<policy::Request> {
        let p = policy::Request::of(self.mode, self.shape, self.check, self.prover_pay)?;
        (1..=request::MAX_QUERIES as u8).contains(&self.n_queries).then_some(p)
    }

    /// The verdict on a session under `cfg` for this request, by the table every component shares
    /// ([`policy::serve`]: the program applies it to the statement at `Commit`, so a seat that
    /// admits a session by it never works for a statement the program refuses): `Err` with the
    /// name of the rule that refuses it (the verdict a seat's hello sends) and its message.
    /// Nothing is forced on the requester: a seat refuses a split the request did not ask for,
    /// before any work, and a prover a request it would commit unchecked.
    ///
    /// # Errors
    ///
    /// The rule's name and message ([`UNKNOWN_POLICY`] for a policy the table cannot read).
    pub fn verdict(&self, cfg: &pqtlsn_mpc::session::Config) -> std::result::Result<(), (&'static str, &'static str)> {
        let policy = self.policy().ok_or(UNKNOWN_POLICY)?;
        policy::serve(&policy, &cfg.axes()).map_err(|r| (r.name(), r.why()))
    }

    /// Whether the table of combinations has a session under `cfg` for this request.
    #[must_use]
    pub fn allows(&self, cfg: &pqtlsn_mpc::session::Config) -> bool {
        self.verdict(cfg).is_ok()
    }

    /// Why [`Self::allows`] refuses `cfg`, if it does.
    #[must_use]
    pub fn refusal(&self, cfg: &pqtlsn_mpc::session::Config) -> Option<&'static str> {
        self.verdict(cfg).err().map(|(_, why)| why)
    }

    /// The seat's release is on-chain: it alone moves a committed request on (to RELEASED), and
    /// nothing else concludes it.
    #[must_use]
    pub fn released(&self) -> bool {
        (request::RELEASED..=request::NO_ANSWER).contains(&self.state) || self.state == request::FAULTED
    }
}

/// The verdicts a chain seat sends of its own, before sol-pqtlsn's rules ([`policy::Rule`]).
const OWN_VERDICTS: [Verdict; 7] = [
    Verdict { name: UNKNOWN_POLICY.0, why: UNKNOWN_POLICY.1 },
    Verdict {
        name: "request not open",
        why: "the request account is not claimed by a submitter before its deadline for this engine, on the chain the notary watches",
    },
    Verdict {
        name: "not the request's seat",
        why: "the request's seat does not hold this notary's Jorts key and owner or does not name its link key",
    },
    Verdict { name: "seat fee too low", why: "the request's seat fee is below the least this notary works for" },
    Verdict {
        name: "submitter not proven",
        why: "the admission block is not a request address and the Solana signature on the session id of that request's submitter (the key that claimed it, or its requester in self mode)",
    },
    Verdict {
        name: "context not the request's",
        why: "the session's context is not the hash of the notary's program and cluster, the request account named and that account's submitter",
    },
    Verdict {
        name: "prover not the request's submitter",
        why: "the notary serves this prover's key only for requests claimed by the Solana key its operator listed with it",
    },
];

/// Every verdict a chain seat's admission sends besides the notary's own table's: its own, then
/// sol-pqtlsn's rules ([`policy::Rule`], name and message the rule's).
pub const VERDICTS: &[Verdict] = &{
    const N: usize = OWN_VERDICTS.len() + policy::Rule::ALL.len();
    let mut v = [Verdict { name: "", why: "" }; N];
    let mut i = 0;
    while i < N {
        v[i] = if i < OWN_VERDICTS.len() {
            OWN_VERDICTS[i]
        } else {
            let r = policy::Rule::ALL[i - OWN_VERDICTS.len()];
            Verdict { name: r.name(), why: r.why() }
        };
        i += 1;
    }
    v
};

fn verdict(name: &'static str) -> Verdict {
    *VERDICTS.iter().find(|v| v.name == name).expect("a listed verdict")
}

/// The Ed25519 signature, by the Solana key with secret seed `seed`, that a chain-ordered
/// session's admission block carries ([`pqtlsn_sol_wire::context::Admission`]): over
/// [`SUBMITTER_DOMAIN`] and the session id, which hashes the context (the request account and its
/// submitter among it), both parties' keys and both nonces.
#[must_use]
pub fn submitter_proof(seed: &[u8; 32], sid: &[u8; 32]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(seed).sign(&[SUBMITTER_DOMAIN, sid].concat()).to_bytes()
}

/// Whether `sig` is [`submitter_proof`] of session `sid` by the Solana key `submitter`.
#[must_use]
pub fn submitter_proven(submitter: &[u8; 32], sid: &[u8; 32], sig: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (ed25519_dalek::VerifyingKey::from_bytes(submitter), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    key.verify_strict(&[SUBMITTER_DOMAIN, sid].concat(), &ed25519_dalek::Signature::from_bytes(&sig)).is_ok()
}

/// A seat's rule for chain-ordered release ([`DeferredSeat`]): the request account the admission
/// block names, of the watched program, admits the session when the session's context is that
/// request's ([`session_context`]); the seat waits for the commitment there and posts its own
/// release, signed by its Jorts key.
#[derive(Clone)]
pub struct ChainSeat {
    /// What runs this seat: the deployments sol-pqtlsn's table lets it serve
    /// ([`policy::seat_serves`]).
    pub kind: SeatKind,
    pub view: Arc<dyn ChainView>,
    pub poll: Duration,
    pub timeout: Duration,
    pub releaser: Arc<dyn Releaser>,
    /// The Solana key that owns this seat's account.
    pub owner: [u8; 32],
    /// The least [`request::SEAT_FEE`] this seat works for ([`check_seat_fee`]); 0 serves any.
    pub min_seat_fee: u64,
    /// The key that signs releases, which the seat account pins ([`crate::release_key`]).
    pub release_key: Arc<dyn ReleaseKey>,
    /// If set, serve a chain-ordered session only to a prover listed here, and only for a request
    /// whose submitter is the Solana key listed with it: pairs of the SHA3-256 digest of a prover's
    /// ML-DSA-87 key (which the hello proves) and the Solana key it claims requests with (which the
    /// request account names). Every admission proves the Solana key already (its submitter
    /// signature), so a stranger never gets a session for another's request without this; the
    /// list is the operator's own choice of provers. Prepared sessions are then held for listed
    /// keys only.
    pub prover_accounts: Option<Vec<([u8; 32], [u8; 32])>>,
}

impl std::fmt::Debug for ChainSeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainSeat").field("cluster", &self.view.cluster()).field("poll", &self.poll).field("timeout", &self.timeout).finish()
    }
}

impl ChainSeat {
    /// The hold of a session for request `account`, as if admitted: for tests that start a
    /// session past its links.
    #[cfg(test)]
    pub(crate) fn hold_for(&self, account: [u8; 32], link_key: Vec<u8>) -> Box<dyn SeatHold> {
        Box::new(ChainHold { seat: self.clone(), request: account, link_key, committed: None, released: false })
    }
}

impl DeferredSeat for ChainSeat {
    fn admit(&self, a: &Admission<'_>) -> std::result::Result<(Box<dyn SeatHold>, Option<[u8; 32]>), Verdict> {
        let block = pqtlsn_sol_wire::context::Admission::from_bytes(a.proof).ok_or(verdict("submitter not proven"))?;
        let reg = check_registered(&*self.view, &block.request).map_err(|_| verdict("request not open"))?;
        if !submitter_proven(&reg.submitter, a.sid, &block.submitter_sig) {
            return Err(verdict("submitter not proven"));
        }
        // The context the session signs is this seat's program and cluster, the request it read
        // and that request's submitter: what `Commit` requires of the statement.
        if session_context(&self.view.cluster(), &block.request, &reg.submitter) != a.cfg.context {
            return Err(verdict("context not the request's"));
        }
        if let Some(accounts) = &self.prover_accounts {
            if !accounts.iter().any(|(k, sol)| k == a.prover_key && *sol == reg.submitter) {
                return Err(verdict("prover not the request's submitter"));
            }
        }
        // The requester's policy and this session, by the table every component shares
        // (`policy::serve`, which the program applies to the statement at `Commit`), and the
        // deployments this seat's kind serves: the verdict is the name of the rule that refuses.
        reg.verdict(a.cfg).map_err(|(name, why)| Verdict { name, why })?;
        policy::seat_serves(&a.cfg.axes(), self.kind).map_err(|r| Verdict { name: r.name(), why: r.why() })?;
        // The seat fee the request pays is at least the least this seat works for (R6).
        check_seat_fee(&reg, self.min_seat_fee).map_err(|_| verdict("seat fee too low"))?;
        // The request's seat holds this seat's key and owner, checked before any work rather than
        // at release (sol-review-3 L7; F7).
        check_seat(&*self.view, &reg, &self.release_key.public_key(), &self.owner, a.seat_key).map_err(|_| verdict("not the request's seat"))?;
        let hold = ChainHold { seat: self.clone(), request: block.request, link_key: a.seat_key.to_vec(), committed: None, released: false };
        Ok((Box::new(hold), Some(reg.submitter)))
    }

    fn prepares_for(&self, prover_key: &[u8; 32]) -> Option<bool> {
        self.prover_accounts.as_ref().map(|a| a.iter().any(|(k, _)| k == prover_key))
    }

    fn verdicts(&self) -> &'static [Verdict] {
        VERDICTS
    }
}

/// The digest the program stores for the statement message `message` (Keccak-256 of its signed
/// part, the statement).
fn statement_digest(message: &[u8]) -> Result<[u8; 32]> {
    pqtlsn_mpc::quorum::statement_digest(message).ok_or(MpcError::Malformed("statement message"))
}

/// Records `Seal` takes: at most the largest buffer, tiling it.
#[must_use]
pub fn sealable(records: &[Vec<u8>]) -> bool {
    let buf = records.concat();
    buf.len() <= request::MAX_BUFFER as usize && pqtlsn_wire::records::tile(&buf).is_some()
}

/// The request account `account` names the template it was made for (and a pool request carries
/// its bytes), and its policy takes the session: a session over any other request stops before a
/// record is made.
fn check_request(view: &dyn ChainView, account: &[u8; 32], cfg: &pqtlsn_mpc::session::Config, template: &[u8; 32]) -> Result<()> {
    let reg = view
        .account(account)?
        .as_deref()
        .and_then(Registration::read)
        .ok_or(MpcError::Refused("the session's request is not a request account of the program"))?;
    if reg.template != *template {
        return Err(MpcError::Refused("the request is not the template the request account names"));
    }
    // The requester chose how its request may be sent; nothing else is run for it.
    if let Some(why) = reg.refusal(cfg) {
        return Err(MpcError::Refused(why));
    }
    Ok(())
}

/// One admitted chain-ordered session at a [`ChainSeat`].
struct ChainHold {
    seat: ChainSeat,
    request: [u8; 32],
    /// This seat's ML-DSA-87 link key, which the request's seat account must name.
    link_key: Vec<u8>,
    /// The request account as read once it held the committed statement.
    committed: Option<Registration>,
    released: bool,
}

impl SeatHold for ChainHold {
    fn request(&mut self, cfg: &pqtlsn_mpc::session::Config, template: &[u8; 32]) -> Result<()> {
        check_request(&*self.seat.view, &self.request, cfg, template)
    }

    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        sealable(records)
    }

    fn committed(&mut self, message: &[u8]) -> Result<()> {
        let digest = statement_digest(message)?;
        self.committed = Some(wait_committed(&*self.seat.view, &self.request, &digest, self.seat.poll, self.seat.timeout)?);
        Ok(())
    }

    /// Post this seat's own release over the commitment it read: its `SATS_0 xor pad`. The
    /// request's seat must hold this seat's key and owner ([`check_seat`]); the signature is
    /// journaled before it leaves ([`crate::jorts::JortsSeat::release`]), once per request
    /// account and statement, and posted again until the account shows it ([`post_until_seen`]).
    fn release(&mut self, message: &[u8], masked: &[u8]) -> Result<()> {
        use pqtlsn_sol_wire::release::{SeatRelease, MASKED_LEN};
        if std::mem::replace(&mut self.released, true) {
            return Err(MpcError::Protocol("a seat releases once per session"));
        }
        let reg = self.committed.ok_or(MpcError::Protocol("release before the commitment"))?;
        let s = &self.seat;
        check_seat(&*s.view, &reg, &s.release_key.public_key(), &s.owner, &self.link_key)?;
        let masked: [u8; MASKED_LEN] = masked.try_into().map_err(|_| MpcError::Refused("the program opens SHA-256 suites only"))?;
        let rel = SeatRelease {
            program_id: s.view.cluster().program_id,
            request: self.request,
            statement_digest: statement_digest(message)?,
            resp_commit: reg.resp_commit,
            n_records: reg.n_records,
            masked,
        };
        // The window first: a release that cannot land spends no leaf (review A6).
        let end = request::release_end(reg.deadline_slot, reg.commit_slot);
        release_window_open(&*s.view, &self.request, end)?;
        let sig = s.release_key.release(message, &rel)?;
        // Posted is what the account shows, not what one post returned.
        post_until_seen(&*s.view, &*s.releaser, &self.request, &masked, &sig, end, s.poll, REPOST_AFTER, s.timeout)
    }

    fn wait(&self) -> Duration {
        self.seat.timeout
    }
}

/// The prover's side of chain-ordered release ([`DeferredProver`]): as the submitter (Solana seed
/// `submitter`) of request account `request`, it proves so at the hello, names the request, and
/// commits through `committer`. Its session's context is [`ChainProver::context`].
#[derive(Clone)]
pub struct ChainProver {
    pub view: Arc<dyn ChainView>,
    pub committer: Arc<dyn Committer>,
    /// The secret seed of the request's submitter's Solana key (the key that claimed it, or the
    /// requester in self mode; a Solana keypair file's first 32 bytes).
    pub submitter: [u8; 32],
    /// The request account the session is for.
    pub request: [u8; 32],
}

impl ChainProver {
    /// The context of this prover's session ([`session_context`] of its view's program and
    /// cluster, its request and its submitter key): what its `Config::context` must be.
    #[must_use]
    pub fn context(&self) -> [u8; 32] {
        session_context(&self.view.cluster(), &self.request, &solana_address(&self.submitter))
    }
}

impl DeferredProver for ChainProver {
    fn admission(&self, cfg: &pqtlsn_mpc::session::Config, sid: &[u8; 32]) -> Result<Vec<u8>> {
        if cfg.context != self.context() {
            return Err(MpcError::Refused("the session's context is not this prover's request's"));
        }
        let block = pqtlsn_sol_wire::context::Admission { request: self.request, submitter_sig: submitter_proof(&self.submitter, sid) };
        Ok(block.to_bytes().to_vec())
    }

    fn request(&self, cfg: &pqtlsn_mpc::session::Config, template: &[u8; 32]) -> Result<()> {
        check_request(&*self.view, &self.request, cfg, template)
    }

    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        sealable(records)
    }

    fn commit(&self, message: &[u8], records: &[Vec<u8>], pad: &[u8], salt: &[u8; 32]) -> Result<()> {
        let statement = pqtlsn_mpc::quorum::signed_part(message)
            .filter(|s| pqtlsn_wire::statement::kind_of(s) == Some(pqtlsn_wire::statement::Kind::SharedDeferred))
            .and_then(|s| <&[u8; STATEMENT_LEN]>::try_from(s).ok())
            .ok_or(MpcError::Malformed("a deferred statement"))?;
        let pad: &[u8; 32] = pad.try_into().map_err(|_| MpcError::Refused("the program opens SHA-256 suites only"))?;
        let resp = pqtlsn_mpc::quorum::deferred_response_commitment(records).ok_or(MpcError::Malformed("a response the program would not seal"))?;
        self.committer.commit(&self.request, statement, &resp, records, pad, salt)
    }

    fn verdicts(&self) -> &'static [Verdict] {
        VERDICTS
    }
}

/// Why no session may run for a request account ([`check_registered`]), with its cause: a
/// request sent and confirmed but not yet finalized is not yet there, which is not the same as an
/// account of another program or of another layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotServable {
    /// No account at the address at finalized commitment: not created, closed, or not yet
    /// finalized.
    Absent { request: [u8; 32] },
    /// An account another program owns.
    Foreign { request: [u8; 32], owner: [u8; 32], program: [u8; 32] },
    /// An account of the program that is not a request.
    Layout { request: [u8; 32] },
    /// A request in a state no session runs in (`state`), or claimed by nobody.
    NotClaimed { request: [u8; 32], state: u8 },
    /// Its deadline slot has passed.
    PastDeadline { request: [u8; 32], deadline: u64, slot: u64 },
    /// The view could not be read.
    Chain { request: [u8; 32], error: MpcError },
}

impl core::fmt::Display for NotServable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Absent { request } => {
                write!(f, "request {}: no account at finalized commitment yet (not created, closed, or not yet finalized)", base58(request))
            }
            Self::Foreign { request, owner, program } => {
                write!(f, "request {}: owned by {}, not by the program {}", base58(request), base58(owner), base58(program))
            }
            Self::Layout { request } => write!(f, "request {}: an account of the program, but not a request", base58(request)),
            Self::NotClaimed { request, state } if *state == pqtlsn_sol_wire::account::request::CLAIMED => {
                write!(f, "request {}: CLAIMED by no submitter", base58(request))
            }
            Self::NotClaimed { request, state } => {
                write!(
                    f,
                    "request {} is {}: a session runs only for a CLAIMED request",
                    base58(request),
                    pqtlsn_sol_wire::account::request::state_name(*state)
                )
            }
            Self::PastDeadline { request, deadline, slot } => {
                write!(f, "request {}: its deadline slot {deadline} has passed (slot {slot})", base58(request))
            }
            Self::Chain { request, error } => write!(f, "request {}: {error}", base58(request)),
        }
    }
}

impl std::error::Error for NotServable {}

/// Before a session for `account` runs: it is a request account of the watched program, claimed
/// (by a pool prover that claimed it, or by its requester as its own prover), and not past its deadline.
/// Either engine (design D5). Returns it.
pub fn check_registered(view: &dyn ChainView, account: &[u8; 32]) -> core::result::Result<Registration, NotServable> {
    let at = *account;
    let chain = |error| NotServable::Chain { request: at, error };
    let Some(data) = view.account(account).map_err(chain)? else {
        let program = view.cluster().program_id;
        return Err(match view.owner(account).map_err(chain)? {
            Some(owner) if owner != program => NotServable::Foreign { request: at, owner, program },
            Some(_) => NotServable::Layout { request: at },
            None => NotServable::Absent { request: at },
        });
    };
    let r = Registration::read(&data).ok_or(NotServable::Layout { request: at })?;
    if r.state != request::CLAIMED || r.submitter == [0; 32] {
        return Err(NotServable::NotClaimed { request: at, state: r.state });
    }
    let slot = view.slot().map_err(chain)?;
    if slot >= r.deadline_slot {
        return Err(NotServable::PastDeadline { request: at, deadline: r.deadline_slot, slot });
    }
    Ok(r)
}

/// How the chain names an ML-DSA-87 link key: Keccak-256 of its encoding
/// ([`pqtlsn_sol_wire::account::seat::LINK_KEY`], and an attestation's `LINK_KEY_HASH`).
#[must_use]
pub fn link_key_hash(link_key: &[u8]) -> [u8; 32] {
    pqtlsn_sol_wire::account::seat::link_key_hash(&pqtlsn_crypto::keccak::Keccak256, link_key)
}

/// The request's seat as the view shows it: a live seat account of the watched program.
fn seat_account(view: &dyn ChainView, reg: &Registration) -> Result<Vec<u8>> {
    seat_account_at(view, &reg.seat)
}

/// The link key the seat account at `seat` names ([`seat_link_key`], for a seat no request names
/// yet): what a prover prepares a session with before its request exists
/// ([`pqtlsn_mpc::remote::prepare_prover`]). The bind checks the request's own seat again. Checked
/// against the address as [`opened_link_key`] checks it.
pub fn link_key_of_seat(view: &dyn ChainView, seat: &[u8; 32]) -> Result<[u8; 32]> {
    opened_link_key(view, seat)
}

/// Why a prover refuses a seat account whose link key its address does not name.
pub const SEAT_NOT_OPENED: &str = "the seat account's link key is not the one its address was created with";

/// The link key of the seat account at `seat`, kept only if `seat` is the address the program
/// gives a seat created with it: `seat` is the program-derived address of
/// [`pqtlsn_sol_wire::account::seat::digest`] over the account's owner, genesis, first Jorts key
/// and expiry and this link key ([`pqtlsn_sol_wire::account::seat::opening`]: the account keeps
/// them all), under the program this view watches (the operator's configuration, not the chain's
/// answer). So the key rests on the address the prover was given, not on the view: the program
/// creates a live seat only at that address and never changes its link key, and a view that
/// reports another link key for the address would have to find another preimage of it.
pub fn opened_link_key(view: &dyn ChainView, seat: &[u8; 32]) -> Result<[u8; 32]> {
    use pqtlsn_sol_wire::account::seat as st;
    let data = seat_account_at(view, seat)?;
    let opens = st::opening(&data)
        .and_then(|created| st::digest(&pqtlsn_crypto::keccak::Keccak256, &data[st::OWNER..st::OWNER + 32].try_into().ok()?, &created))
        .and_then(|d| crate::soltx::find_program_address(&[pqtlsn_sol_wire::account::SEAT_SEED, &d], &view.cluster().program_id))
        .is_some_and(|(a, _)| a == *seat);
    if !opens {
        return Err(MpcError::Refused(SEAT_NOT_OPENED));
    }
    Ok(data[st::LINK_KEY..st::LINK_KEY + 32].try_into().expect("32 bytes"))
}

fn seat_account_at(view: &dyn ChainView, seat: &[u8; 32]) -> Result<Vec<u8>> {
    use pqtlsn_sol_wire::account::seat as st;
    let seat = view.account(seat)?.ok_or(MpcError::Refused("the request's seat is not an account of the program"))?;
    if seat.get(..8) != Some(&st::MAGIC[..]) || seat.len() != st::LEN {
        return Err(MpcError::Refused("the request's seat is not a seat"));
    }
    Ok(seat)
}

/// The request's seat (an account of the watched program) holds this seat's Jorts key `pk` and
/// its owner `owner` (sol-review F7): a seat works only for a request that pays the seat fee to its
/// own operator. And it names this seat's ML-DSA-87 link key `link_key`: a prover runs a session
/// only with the key the seat account names ([`seat_link_key`]), so a seat whose account names
/// another refuses here instead of being refused by every prover.
pub fn check_seat(
    view: &dyn ChainView,
    reg: &Registration,
    pk: &[u8; pqtlsn_sol_wire::jorts::PK_LEN],
    owner: &[u8; 32],
    link_key: &[u8],
) -> Result<()> {
    use pqtlsn_sol_wire::account::seat as st;
    let seat = seat_account(view, reg)?;
    if seat[st::PK_SEED..st::PK_SEED + pqtlsn_sol_wire::jorts::PK_LEN] != pk[..] || seat[st::OWNER..st::OWNER + 32] != owner[..] {
        return Err(MpcError::Refused("the request's seat does not hold this seat's key and owner"));
    }
    if seat[st::LINK_KEY..st::LINK_KEY + 32] != link_key_hash(link_key) {
        return Err(MpcError::Refused("the request's seat names another link key than this seat's"));
    }
    Ok(())
}

/// The link key of the request's seat, as its account names it
/// ([`pqtlsn_sol_wire::account::seat::LINK_KEY`], [`link_key_hash`] of an ML-DSA-87 key): the one
/// key a prover of this request accepts at the far end of its link
/// ([`pqtlsn_mpc::remote::SeatKey::OnChain`]). The seat account is the program's, made by the seat's
/// owner and named by the request; the link key in it never changes. Kept only if the request's
/// seat address opens to it ([`opened_link_key`]); which address that is, the request as the view
/// reads it says: a prover that knows its seat otherwise (the one it named) compares first.
pub fn seat_link_key(view: &dyn ChainView, reg: &Registration) -> Result<[u8; 32]> {
    opened_link_key(view, &reg.seat)
}

/// The request pays the seat at least `min_seat_fee`, the least its operator works for (design
/// ruling R6). The fee is fixed in the request account at creation, so a seat refuses before any
/// work rather than after it.
pub fn check_seat_fee(reg: &Registration, min_seat_fee: u64) -> Result<()> {
    if reg.seat_fee < min_seat_fee {
        return Err(MpcError::Refused("the request's seat fee is below this seat's minimum"));
    }
    Ok(())
}

/// Wait until `account`, as the view reads it, holds `digest` as its committed statement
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
        if r.state == request::EXPIRED || view.slot()? >= r.deadline_slot {
            return Err(MpcError::Refused("the request's deadline passed before the commitment"));
        }
        if start.elapsed() >= timeout {
            return Err(MpcError::Refused("no commitment within the timeout"));
        }
        sleep(poll);
    }
}

/// Whether the program takes the seat's release for `r` now (until its release window ends):
/// committed, not yet released.
#[must_use]
pub fn takes_releases(r: &Registration) -> bool {
    r.state == request::COMMITTED && !r.settled
}

/// Before a seat signs a release (spending a one-time leaf, which is journaled) and posts it: the
/// request still takes releases and the view's slot is not past `release_end`, the last slot a
/// release can land (review A6: a release that cannot land spends the leaf and discloses the
/// release for nothing; repeated, it wears a public seat's keys out). A request that already shows
/// the release passes: the seat is finishing what it began, and [`post_until_seen_with`] posts
/// nothing new.
pub fn release_window_open(view: &dyn ChainView, request: &[u8; 32], release_end: u64) -> Result<()> {
    let r = view.account(request)?.as_deref().and_then(Registration::read).ok_or(MpcError::Refused("the request account is gone"))?;
    if r.released() {
        return Ok(());
    }
    if !takes_releases(&r) {
        return Err(MpcError::Refused("the request settled or expired: no release can land"));
    }
    if view.slot()? > release_end {
        return Err(MpcError::Refused("the release window has passed: nothing is signed"));
    }
    Ok(())
}

/// How long a seat waits for a release it posted to show in its view before it posts the same
/// signed release again (finality is about 32 slots, some 13 s).
pub const REPOST_AFTER: Duration = Duration::from_secs(20);

/// Post the seat's release and post the same signed release again until the request account
/// shows it in the view. A post that was confirmed on a fork the cluster then dropped never
/// reaches the canonical chain; a post the RPC lost never lands at all; either way the seat has
/// spent the leaf and journaled the signature, and only the account says the release is there. A
/// failed post is not final either (the first may have landed meanwhile, and the program refuses a
/// second): what decides is the account. Refused when the account shows the request settled or
/// expired without the release, when the view's slot is past `release_end` (the last slot a release
/// can land), or after `timeout`; the last post's error, if any, is returned then. Each of these is
/// checked before every post, the first included (review A6).
#[allow(clippy::too_many_arguments)]
pub fn post_until_seen(
    view: &dyn ChainView,
    releaser: &dyn Releaser,
    request: &[u8; 32],
    masked: &[u8; 32],
    sig: &[u8],
    release_end: u64,
    poll: Duration,
    repost: Duration,
    timeout: Duration,
) -> Result<()> {
    post_until_seen_with(view, &|| releaser.release(request, masked, sig), request, release_end, poll, repost, timeout)
}

/// [`post_until_seen`] for any posting of the seat's release (`post`).
pub fn post_until_seen_with(
    view: &dyn ChainView,
    post: &dyn Fn() -> Result<()>,
    request: &[u8; 32],
    release_end: u64,
    poll: Duration,
    repost: Duration,
    timeout: Duration,
) -> Result<()> {
    let start = Instant::now();
    let mut last = None;
    let mut posted: Option<Instant> = None;
    loop {
        let r = view.account(request)?.as_deref().and_then(Registration::read).ok_or(MpcError::Refused("the request account is gone"))?;
        if r.released() {
            return Ok(());
        }
        if !takes_releases(&r) {
            return Err(MpcError::Refused("the request settled or expired without the seat's release"));
        }
        if view.slot()? > release_end || start.elapsed() >= timeout {
            return Err(last.unwrap_or(MpcError::Refused("the release did not land in its window")));
        }
        if posted.is_none_or(|p| p.elapsed() >= repost) {
            posted = Some(Instant::now());
            last = post().err().or(last);
        } else {
            sleep(poll);
        }
    }
}

#[cfg(any(test, feature = "test-chain"))]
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
    /// The seat request accounts registered from now on name ([`FakeChain::add_seat`]).
    pub seat: Mutex<[u8; 32]>,
    /// Whose key the fake committer posts with.
    pub poster: Mutex<[u8; 32]>,
    /// Post commitments without ever finalizing them (a confirmed-but-unfinalized commitment).
    pub never_finalize: Mutex<bool>,
    /// The releases posted: `(request, masked secret, signature)`.
    pub releases: Mutex<Vec<([u8; 32], [u8; 32], Vec<u8>)>>,
}

#[cfg(any(test, feature = "test-chain"))]
impl FakeChain {
    /// Set the request's [`request::SEAT_FEE`] ([`FakeChain::register`] makes it 0).
    pub fn set_seat_fee(&self, address: [u8; 32], fee: u64) {
        if let Some(b) = self.accounts.lock().unwrap().get_mut(&address) {
            b[request::SEAT_FEE..request::SEAT_FEE + 8].copy_from_slice(&fee.to_le_bytes());
        }
    }

    /// Set the request's [`request::REQUEST_SHAPE`] ([`FakeChain::register`] makes a joint one).
    pub fn set_shape(&self, address: [u8; 32], shape: u8) {
        if let Some(b) = self.accounts.lock().unwrap().get_mut(&address) {
            b[request::REQUEST_SHAPE] = shape;
            // As the program creates it: a request with a tail is its requester's own
            // (`policy::Rule::PoolTail`).
            if shape != request::SHAPE_JOINT {
                b[request::MODE] = request::MODE_SELF;
            }
        }
    }

    /// A claimed request account at `address` for the request template of digest `template`
    /// (claimed at slot 0, its claim window up to the deadline): one query, joint.
    pub fn register(&self, address: [u8; 32], submitter: [u8; 32], deadline_slot: u64, template: [u8; 32]) {
        let mut b = vec![0u8; request::HEAD_LEN];
        b[..8].copy_from_slice(&request::MAGIC);
        b[request::STATE] = request::CLAIMED;
        b[request::TEMPLATE..request::TEMPLATE + 32].copy_from_slice(&template);
        b[request::N_QUERIES] = 1;
        b[request::SEAT..request::SEAT + 32].copy_from_slice(&*self.seat.lock().unwrap());
        b[request::SUBMITTER..request::SUBMITTER + 32].copy_from_slice(&submitter);
        b[request::DEADLINE_SLOT..request::DEADLINE_SLOT + 8].copy_from_slice(&deadline_slot.to_le_bytes());
        b[request::CLAIM_WINDOW..request::CLAIM_WINDOW + 8].copy_from_slice(&deadline_slot.to_le_bytes());
        self.accounts.lock().unwrap().insert(address, b);
        *self.poster.lock().unwrap() = submitter;
    }

    /// A seat at `address` owned by `owner` with the Jorts public key `pk` and the ML-DSA-87 link
    /// key `link_key`; the request accounts registered afterwards name it.
    pub fn add_seat(&self, address: [u8; 32], owner: [u8; 32], pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN], link_key: &[u8]) {
        use pqtlsn_sol_wire::account::seat as st;
        let mut b = vec![0u8; st::LEN];
        b[..8].copy_from_slice(&st::MAGIC);
        b[st::OWNER..st::OWNER + 32].copy_from_slice(&owner);
        b[st::PK_SEED..st::PK_SEED + pk.len()].copy_from_slice(&pk);
        b[st::LINK_KEY..st::LINK_KEY + 32].copy_from_slice(&link_key_hash(link_key));
        b[st::FIRST_PK_SEED..st::FIRST_PK_SEED + pk.len()].copy_from_slice(&pk);
        self.accounts.lock().unwrap().insert(address, b);
        *self.seat.lock().unwrap() = address;
    }

    /// A seat as the program's `CreateSeat` makes it: at the address its owner `owner`, this
    /// view's genesis, first Jorts key `pk`, `expiry` and link key `link_key` derive under this
    /// view's program, holding them; the request accounts registered afterwards name it. Returns
    /// the address.
    pub fn create_seat(&self, owner: [u8; 32], pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN], expiry: u64, link_key: &[u8]) -> [u8; 32] {
        use pqtlsn_sol_wire::account::seat as st;
        let created = st::created(&self.cluster.genesis, &pk, expiry, &link_key_hash(link_key));
        let digest = st::digest(&pqtlsn_crypto::keccak::Keccak256, &owner, &created).expect("CREATE_LEN bytes");
        let (address, bump) =
            crate::soltx::find_program_address(&[pqtlsn_sol_wire::account::SEAT_SEED, &digest], &self.cluster.program_id).expect("a seat address");
        self.add_seat(address, owner, pk, link_key);
        if let Some(b) = self.accounts.lock().unwrap().get_mut(&address) {
            b[st::DIGEST..st::DIGEST + 32].copy_from_slice(&digest);
            b[st::GENESIS..st::GENESIS + 32].copy_from_slice(&self.cluster.genesis);
            b[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
            b[st::FIRST_EXPIRY..st::FIRST_EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
            b[st::BUMP] = bump;
        }
        address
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

#[cfg(any(test, feature = "test-chain"))]
impl ChainView for FakeChain {
    fn cluster(&self) -> Cluster {
        self.cluster
    }

    fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        Ok(self.accounts.lock().unwrap().get(address).cloned())
    }

    /// Every account the fake chain holds is the program's.
    fn owner(&self, address: &[u8; 32]) -> Result<Option<[u8; 32]>> {
        Ok(self.accounts.lock().unwrap().contains_key(address).then_some(self.cluster.program_id))
    }

    fn slot(&self) -> Result<u64> {
        Ok(*self.slot.lock().unwrap())
    }
}

#[cfg(any(test, feature = "test-chain"))]
impl Committer for FakeChain {
    /// As the program's `Commit` and `Seal`: a deferred statement (kind 2) whose context is this
    /// chain's program and genesis, `request` and the request's submitter, and a pad that opens its
    /// pad commitment.
    fn commit(
        &self,
        request: &[u8; 32],
        statement: &[u8; STATEMENT_LEN],
        resp: &[u8; 32],
        records: &[Vec<u8>],
        pad: &[u8; 32],
        salt: &[u8; 32],
    ) -> Result<()> {
        use pqtlsn_wire::Keccak;
        let st = pqtlsn_wire::statement::Statement::from_bytes(statement).map_err(|_| MpcError::Malformed("statement"))?;
        let submitter = self.account(request)?.as_deref().and_then(Registration::read).map(|r| r.submitter);
        if submitter.is_none_or(|s| st.core().context != session_context(&self.cluster, request, &s)) {
            return Err(MpcError::Refused("the program refused the statement's context"));
        }
        if st.pad_commit() != Some(pqtlsn_mpc::quorum::pad_commitment(pad, salt)) {
            return Err(MpcError::Refused("the program refused the pad"));
        }
        let poster = *self.poster.lock().unwrap();
        if self.post_commitment(request, &poster, &pqtlsn_crypto::keccak::Keccak256.hash(statement), resp, records.len() as u32, pad) {
            Ok(())
        } else {
            Err(MpcError::Refused("the program refused the commitment"))
        }
    }
}

#[cfg(any(test, feature = "test-chain"))]
/// The fake chain takes a release as the program's `Release` would, once, while the request is
/// committed: the signature over the stored commitment; the request is then released. (It does
/// not check the masked secret against the secret's commitment, which it does not hold.)
impl Releaser for FakeChain {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], sig: &[u8]) -> Result<()> {
        use pqtlsn_sol_wire::account::seat as st;
        let mut accounts = self.accounts.lock().unwrap();
        let b = accounts.get(request).ok_or(MpcError::Refused("no such request"))?.clone();
        let reg = Registration::read(&b).ok_or(MpcError::Refused("no such request"))?;
        let seat = accounts.get(&reg.seat).ok_or(MpcError::Refused("no seat"))?;
        let pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN] = seat[st::PK_SEED..st::PK_SEED + pqtlsn_sol_wire::jorts::PK_LEN].try_into().expect("40 bytes");
        let rel = pqtlsn_sol_wire::release::SeatRelease {
            program_id: self.cluster.program_id,
            request: *request,
            statement_digest: reg.statement_digest,
            resp_commit: reg.resp_commit,
            n_records: reg.n_records,
            masked: *masked,
        };
        let sig: &[u8; pqtlsn_sol_wire::jorts::SIG_LEN] = sig.try_into().map_err(|_| MpcError::Malformed("release signature"))?;
        if reg.state != request::COMMITTED
            || pqtlsn_sol_wire::jorts::verify(&pqtlsn_crypto::keccak::Keccak256, &pk, &rel.digest(&pqtlsn_crypto::keccak::Keccak256), sig).is_none()
        {
            return Err(MpcError::Refused("the program refused the release"));
        }
        accounts.get_mut(request).expect("read above")[request::STATE] = request::RELEASED;
        self.releases.lock().unwrap().push((*request, *masked, sig.to_vec()));
        Ok(())
    }
}

/// One JSON-RPC endpoint a seat reads: plain HTTP to a loopback address (a validator on the seat's
/// own host), or HTTPS (`https://host[:port][/path]`) through pqtlsn's own TLS 1.3 client
/// ([`pqtlsn_mpc::clear::ClearEngine`]: `X25519MLKEM768`, `TLS_CHACHA20_POLY1305_SHA256`, the
/// certificate checked under `roots`: the Mozilla roots unless the operator pins others,
/// [`Endpoint::with_roots`]). Plain HTTP to anything else is refused: any party on the path would
/// be a lying RPC (sol-review-3 L1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// `host:port` with `host` one of `127.0.0.1`, `[::1]`, `localhost`.
    Loopback(String),
    Https {
        host: String,
        port: u16,
        path: String,
        /// The anchors the endpoint's certificate must chain to. An attested seat pins them in
        /// its measured image (`chain.rpc_roots`), so a host that intercepts its RPC traffic
        /// needs a certificate under them.
        roots: pqtlsn_tls::webpki::Roots,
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
            return Ok(Self::Https { host: host.to_string(), port, path, roots: pqtlsn_tls::webpki::Roots::Mozilla });
        }
        let rest = s.strip_prefix("http://").unwrap_or(s).trim_end_matches('/');
        let host = rest.rsplit_once(':').map(|(h, _)| h).ok_or(bad)?;
        if !matches!(host, "127.0.0.1" | "[::1]" | "localhost") {
            return Err(MpcError::Refused("plain HTTP is for a validator on this host only; use https:// for any other RPC"));
        }
        Ok(Self::Loopback(rest.to_string()))
    }

    /// This endpoint with its certificate checked under `roots` (an HTTPS endpoint; a loopback one
    /// has no certificate).
    #[must_use]
    pub fn with_roots(self, roots: &pqtlsn_tls::webpki::Roots) -> Self {
        match self {
            Self::Https { host, port, path, .. } => Self::Https { host, port, path, roots: roots.clone() },
            e @ Self::Loopback(_) => e,
        }
    }

    /// One JSON-RPC call: `body` posted, the response body returned (status 200 only). For reads
    /// that need no agreement, such as a prover's discovery of open requests (`pqtlsn
    /// prover-daemon`), which only decides what to look at through an [`RpcChain`].
    ///
    /// A public endpoint that answers 429 (api.devnet.solana.com does, under a seat's or a
    /// prover's polling) is asked again after its `Retry-After`, else after 0.5 s doubling to 8 s,
    /// for up to about 40 s: every call made here is a read, or a `sendTransaction`
    /// ([`crate::soltx`]), which one signature makes safe to repeat.
    pub fn call(&self, body: &str) -> Result<String> {
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        {
            self.call_host(body)
        }
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        {
            let mut backoff = Duration::from_millis(500);
            let mut waited = Duration::ZERO;
            loop {
                match self.call_direct(body)? {
                    Answer::Body(b) => return Ok(b),
                    Answer::TooMany(_) if waited >= Duration::from_secs(40) => return Err(MpcError::Protocol("validator RPC status 429")),
                    Answer::TooMany(after) => {
                        let wait = after.map_or(backoff, |s| Duration::from_secs(s.min(10)));
                        std::thread::sleep(wait);
                        waited += wait;
                        backoff = (backoff * 2).min(Duration::from_secs(8));
                    }
                }
            }
        }
    }

    /// A seat in a browser tab: the page posts the call (with the browser's own HTTP and TLS) to
    /// the URL this endpoint names and hands back the body of a status-200 answer.
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    fn call_host(&self, body: &str) -> Result<String> {
        let url = match self {
            Self::Loopback(addr) => format!("http://{addr}/"),
            Self::Https { host, port, path, .. } => format!("https://{host}:{port}{path}"),
        };
        let n = pqtlsn_host::post(&url, body).ok_or(MpcError::Protocol("validator RPC"))?;
        let mut out = vec![0; n];
        pqtlsn_host::take_response(&mut out);
        String::from_utf8(out).map_err(|_| MpcError::Malformed("validator RPC response"))
    }

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn call_direct(&self, body: &str) -> Result<Answer> {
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
            Self::Https { host, port, path, roots } => {
                use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
                let io = |_| MpcError::Protocol("validator RPC");
                let headers = [("Content-Type".to_string(), "application/json".to_string())];
                let request = pqtlsn_tls::http::build_post_request(host, path, &headers, body.as_bytes())
                    .map_err(|_| MpcError::Refused("the RPC request is outside the HTTP grammar"))?;
                // The certificate's validity is judged by this machine's clock. In a TD that clock
                // is the host's; an attested seat bounds it by chain time ([`RpcChain::chain_time`]).
                let mut policy = pqtlsn_tls::flight::FlightPolicy::web(host.as_str(), pqtlsn_mpc::quorum::unix_now());
                policy.roots = roots.clone();
                let mut engine = pqtlsn_mpc::clear::ClearEngine::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, policy);
                let mut stream = std::net::TcpStream::connect((host.as_str(), *port)).map_err(io)?;
                stream.set_read_timeout(Some(Duration::from_secs(20))).map_err(io)?;
                pqtlsn_mpc::notarize::notarize(&mut engine, &mut stream, host, &request, &[], pqtlsn_mpc::notarize::Timing::default())?
                    .response_plaintext
            }
        };
        let text = String::from_utf8(text).map_err(|_| MpcError::Malformed("validator RPC response"))?;
        let (head, body) = text.split_once("\r\n\r\n").ok_or(MpcError::Malformed("validator RPC response"))?;
        if head.starts_with("HTTP/1.1 429") {
            let after = head.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("retry-after").then(|| v.trim().parse().ok())?
            });
            return Ok(Answer::TooMany(after));
        }
        if !head.starts_with("HTTP/1.1 200") {
            return Err(MpcError::Protocol("validator RPC status"));
        }
        if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            return dechunk(body).ok_or(MpcError::Malformed("validator RPC chunking")).map(Answer::Body);
        }
        Ok(Answer::Body(body.to_string()))
    }
}

/// What one HTTP exchange with an RPC endpoint gave: the body of a 200, or a 429 with its
/// `Retry-After` in seconds.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
enum Answer {
    Body(String),
    TooMany(Option<u64>),
}

/// A [`ChainView`] over validators' JSON-RPC (`getAccountInfo` and `getSlot` at `finalized`): the
/// distinct [`Endpoint`]s the seat's operator chooses, every account read the same from all of
/// them, so with two or more one lying or intercepted RPC cannot make a seat sign and journal a
/// release for a commitment that is not the chain's (sol-review-3 L1; plan attack A9). One
/// endpoint is the operator's choice: the view is a liveness input to the session's one seat. Its
/// [`Commitment`] is a client's: what [`Self::call`]ers and the sender ([`crate::soltx`]) wait for,
/// never what the view reads. Account addresses are base58, account data base64, both decoded here.
pub struct RpcChain {
    pub cluster: Cluster,
    endpoints: Vec<Endpoint>,
    commitment: Commitment,
    /// Set once the endpoints agreed that their cluster's genesis hash is [`Cluster::genesis`].
    genesis_checked: OnceLock<()>,
}

/// The widest spread of the endpoints' Clock readings [`RpcChain::chain_time`] accepts, in seconds.
pub const CHAIN_TIME_SPREAD: i64 = 10;

/// `SysvarC1ock11111111111111111111111111111111`, and the owner of every sysvar.
const CLOCK_SYSVAR: [u8; 32] =
    [6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0];
const SYSVAR_OWNER: [u8; 32] =
    [6, 167, 213, 23, 24, 117, 247, 41, 199, 61, 147, 64, 143, 33, 97, 32, 6, 126, 216, 140, 118, 224, 140, 40, 127, 193, 148, 96, 0, 0, 0, 0];

/// Rounds an [`RpcChain`] read is retried while its endpoints disagree (they may be a slot or two
/// apart at finalized commitment), 400 ms apart.
pub const AGREE_TRIES: usize = 6;

impl RpcChain {
    /// Endpoints ([`Endpoint::parse`]) on distinct hosts, at least one: two paths or ports of one
    /// host, or `127.0.0.1` and `localhost`, are one source, and one source is what a second
    /// endpoint is there to check. (Two names of one machine are not detected; the operator names
    /// independent providers.) Before the first read, the endpoints must agree that their cluster
    /// is the one `cluster.genesis` names.
    pub fn new(cluster: Cluster, endpoints: &[&str], commitment: Commitment) -> Result<Self> {
        let endpoints = endpoints.iter().map(|e| Endpoint::parse(e.trim())).collect::<Result<Vec<_>>>()?;
        if endpoints.is_empty() || (1..endpoints.len()).any(|i| endpoints[..i].iter().any(|e| e.host() == endpoints[i].host())) {
            return Err(MpcError::Refused("a seat reads the chain from RPC endpoints on distinct hosts"));
        }
        Ok(Self { cluster, endpoints, commitment, genesis_checked: OnceLock::new() })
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

    /// The commitment a client's reads and sends wait for (not the [`ChainView`]'s: `finalized`).
    #[must_use]
    pub fn commitment(&self) -> Commitment {
        self.commitment
    }

    /// Every HTTPS endpoint's certificate checked under `roots` instead of the Mozilla roots.
    #[must_use]
    pub fn with_roots(mut self, roots: &pqtlsn_tls::webpki::Roots) -> Self {
        self.endpoints = self.endpoints.into_iter().map(|e| e.with_roots(roots)).collect();
        self
    }

    /// The cluster's time (the Clock sysvar's `unix_timestamp`, the validators' stake-weighted
    /// estimate) at the view's commitment, read from every endpoint: the earliest of their answers,
    /// refused if they are more than [`CHAIN_TIME_SPREAD`] seconds apart (endpoints a slot or two
    /// apart differ by a second or so; a further spread is a lying endpoint). What a TD uses to
    /// bound the clock its host gives it.
    pub fn chain_time(&self) -> Result<i64> {
        self.on_cluster()?;
        let t = self
            .endpoints
            .iter()
            .map(|e| {
                let d = e.owned_by(&CLOCK_SYSVAR, &SYSVAR_OWNER, self.commitment)?.ok_or(MpcError::Malformed("no Clock sysvar"))?;
                d.get(32..40).map(|b| i64::from_le_bytes(b.try_into().expect("8 bytes"))).ok_or(MpcError::Malformed("the Clock sysvar"))
            })
            .collect::<Result<Vec<i64>>>()?;
        let (lo, hi) = (t.iter().min().copied(), t.iter().max().copied());
        match (lo, hi) {
            (Some(lo), Some(hi)) if hi - lo <= CHAIN_TIME_SPREAD => Ok(lo),
            (Some(_), Some(_)) => Err(MpcError::Refused("the RPC endpoints disagree about the chain's time")),
            _ => Err(MpcError::Protocol("no RPC endpoint")),
        }
    }

    /// The newest `(slot, hash)` of the cluster's `SlotHashes` sysvar at the view's commitment, as
    /// the first endpoint that answers gives it: what an attested seat binds in its quote so the
    /// program can see the quote is recent. (An endpoint that invents one makes the registration
    /// fail: liveness, no more.)
    pub fn slot_hash(&self) -> Result<(u64, [u8; 32])> {
        self.on_cluster()?;
        let mut last = MpcError::Protocol("no RPC endpoint");
        for e in &self.endpoints {
            match e.owned_by(&pqtlsn_sol_wire::attest::SLOT_HASHES, &SYSVAR_OWNER, self.commitment) {
                Ok(d) => return d.as_deref().and_then(pqtlsn_sol_wire::attest::newest_slot_hash).ok_or(MpcError::Malformed("the SlotHashes sysvar")),
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    /// `read` from every endpoint until all give the same value.
    fn agree<T: PartialEq>(&self, read: impl Fn(&Endpoint) -> Result<T>) -> Result<T> {
        for round in 0..AGREE_TRIES {
            let mut got = self.endpoints.iter().map(&read).collect::<Result<Vec<T>>>()?;
            if got.windows(2).all(|w| w[0] == w[1]) {
                return Ok(got.swap_remove(0));
            }
            if round + 1 < AGREE_TRIES {
                sleep(Duration::from_millis(400));
            }
        }
        Err(MpcError::Refused("the RPC endpoints disagree about the chain"))
    }
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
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

impl Endpoint {
    /// The data of `address` at `commitment` if it exists and `owner` owns it.
    fn owned_by(&self, address: &[u8; 32], owner: &[u8; 32], commitment: Commitment) -> Result<Option<Vec<u8>>> {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["{}",{{"encoding":"base64","commitment":"{}"}}]}}"#,
            base58(address),
            commitment.rpc()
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
        pqtlsn_crypto::base64_decode(&resp.as_bytes()[i..i + end]).map(Some).ok_or(MpcError::Malformed("validator RPC base64"))
    }

    /// The owner of the account at `address`, if one is there.
    fn owner_of(&self, address: &[u8; 32], commitment: Commitment) -> Result<Option<[u8; 32]>> {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["{}",{{"encoding":"base64","dataSlice":{{"offset":0,"length":0}},"commitment":"{}"}}]}}"#,
            base58(address),
            commitment.rpc()
        );
        let resp = self.call(&body)?;
        if resp.contains(r#""value":null"#) {
            return Ok(None);
        }
        let got = json_field(&resp, "owner").ok_or(MpcError::Malformed("validator RPC account"))?;
        base58_decode(got).and_then(|v| v.try_into().ok()).map(Some).ok_or(MpcError::Malformed("validator RPC account owner"))
    }

    fn slot(&self, commitment: Commitment) -> Result<u64> {
        let resp = self.call(&format!(r#"{{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[{{"commitment":"{}"}}]}}"#, commitment.rpc()))?;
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
        Self::new(Cluster::default(), endpoints, Commitment::Finalized)?.agree(Endpoint::genesis_hash)
    }
}

impl ChainView for RpcChain {
    fn cluster(&self) -> Cluster {
        self.cluster
    }

    fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.on_cluster()?;
        self.agree(|e| e.owned_by(address, &self.cluster.program_id, Commitment::Finalized))
    }

    fn owner(&self, address: &[u8; 32]) -> Result<Option<[u8; 32]>> {
        self.on_cluster()?;
        self.agree(|e| e.owner_of(address, Commitment::Finalized))
    }

    /// The lowest finalized slot the endpoints report.
    fn slot(&self) -> Result<u64> {
        self.on_cluster()?;
        self.endpoints
            .iter()
            .map(|e| e.slot(Commitment::Finalized))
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A request's response check (`request::CHECK`) admits only a session running at least that
    /// check: a seat refuses at its hello, and a prover before its request record, a session whose
    /// commit rule would be weaker than the rule the program faults by. The verdicts are the
    /// table's ([`policy::serve`]); this pins the ones the reviews found missing.
    #[test]
    fn a_checked_request_allows_only_a_session_running_its_check() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::session::{Config, Mode, ResponseCheck};
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        let reg = |check: u8| {
            let mut a = vec![0u8; request::HEAD_LEN + request::QUERY_SIZE];
            a[..8].copy_from_slice(&request::MAGIC);
            a[request::N_QUERIES] = 1;
            a[request::CHECK] = check;
            Registration::read(&a).unwrap()
        };
        let rule = |r: &Registration, c: &Config| r.verdict(c).err().map(|(name, _)| name);
        let both = request::CHECK_TAGS | request::CHECK_CLOSE;
        for (check, run, ok) in [
            (0, ResponseCheck::Off, true),
            (0, ResponseCheck::Tags, true),
            (request::CHECK_TAGS, ResponseCheck::Off, false),
            (request::CHECK_TAGS, ResponseCheck::Tags, true),
            (request::CHECK_TAGS, ResponseCheck::TagsAndClose, true),
            (both, ResponseCheck::Tags, false),
            (both, ResponseCheck::TagsAndClose, true),
        ] {
            let c = Config { response_check: run, ..cfg };
            assert_eq!(reg(check).allows(&c), ok, "request check {check}, session {run:?}");
            // A refusal names the response check, not the shape the session does have.
            assert_eq!(rule(&reg(check), &c), (!ok).then_some("CheckNotRun"));
            // System read F4: the program opens only ChaCha20-Poly1305.
            let aes = Config { suite: CipherSuite::Aes128GcmSha256, response_check: ResponseCheck::Off, ..c };
            assert_eq!(rule(&reg(0), &aes), Some("ChainSuite"), "an AES session can never be committed");
        }
        assert_eq!(
            reg(both).refusal(&Config { response_check: ResponseCheck::Tags, ..cfg }),
            Some("the request account demands a response check this session does not run")
        );
        // System-read F5: a split asking the server to update its keys can never pass the check
        // (the server answers under the next secret, the check reads under the first).
        let mut tail = reg(request::CHECK_TAGS);
        tail.mode = request::MODE_SELF;
        tail.shape = request::SHAPE_PROVER_TAIL;
        for (ask_server, ok) in [(false, true), (true, false)] {
            let c =
                Config { response_check: ResponseCheck::Tags, request_split: pqtlsn_mpc::keyupdate::RequestSplit::ProverTail { ask_server }, ..cfg };
            assert_eq!(rule(&tail, &c), (!ok).then_some("CheckAsksServer"), "ask_server {ask_server}");
            let mut unchecked = tail;
            unchecked.check = 0;
            assert!(unchecked.allows(&Config { response_check: ResponseCheck::Off, ..c }), "without the check, ask_server {ask_server}");
        }
        // A pool request with a tail is not a policy the program makes; a seat works for none.
        tail.mode = request::MODE_POOL;
        assert_eq!(
            rule(
                &tail,
                &Config {
                    response_check: ResponseCheck::Tags,
                    request_split: pqtlsn_mpc::keyupdate::RequestSplit::ProverTail { ask_server: false },
                    ..cfg
                }
            ),
            Some("PoolTail")
        );
        // Bytes no axis has: another build's account.
        let mut unknown = reg(0);
        unknown.shape = 9;
        assert_eq!(unknown.verdict(&cfg), Err(UNKNOWN_POLICY));
        let mut faulted = reg(both);
        faulted.state = request::FAULTED;
        assert!(faulted.released(), "a FAULTED request was released: the seat's work is done");
    }

    /// Found on devnet (2026-12-10): api.devnet.solana.com answers 429 to a polling seat or
    /// prover. An endpoint answering 429 (once with `Retry-After: 0`, once without) and then the
    /// result is asked three times and the call returns the result.
    #[test]
    fn a_429_is_asked_again() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let ok = r#"{"jsonrpc":"2.0","id":1,"result":7}"#;
            let answers = [
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n".to_string(),
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n".to_string(),
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{ok}", ok.len()),
            ];
            for a in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).unwrap();
                s.write_all(a.as_bytes()).unwrap();
            }
        });
        let body = Endpoint::parse(&addr).unwrap().call(r#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#).unwrap();
        assert_eq!(body, r#"{"jsonrpc":"2.0","id":1,"result":7}"#);
        server.join().unwrap();
    }

    /// Item 1 of the seat-pin follow-ups: a prover keeps a seat account's link key only if the
    /// seat's address opens to it, so a view that reports another link key (or owner, or first
    /// key) for the address it was given is refused; a seat whose key rotated and whose expiry was
    /// lowered still opens its address from its own bytes.
    #[test]
    fn a_seats_link_key_is_kept_only_if_its_address_opens_to_it() {
        use pqtlsn_sol_wire::account::seat as st;
        let chain = FakeChain { cluster: Cluster { program_id: [0x50; 32], genesis: [0x47; 32] }, ..FakeChain::default() };
        let (owner, pk, link) = ([8; 32], [5; 40], b"the seat's link key".to_vec());
        let seat = chain.create_seat(owner, pk, 1_000, &link);
        assert_eq!(opened_link_key(&chain, &seat).unwrap(), link_key_hash(&link));
        let set = |at: usize, v: &[u8]| chain.accounts.lock().unwrap().get_mut(&seat).unwrap()[at..at + v.len()].copy_from_slice(v);
        // Rotated (another Jorts key, a new epoch) and its expiry lowered: the first ones still open it.
        set(st::PK_SEED, &[6; 40]);
        set(st::EPOCH, &1u32.to_le_bytes());
        set(st::EXPIRY, &900u64.to_le_bytes());
        assert_eq!(opened_link_key(&chain, &seat).unwrap(), link_key_hash(&link), "rotated: opened from FIRST_*");
        // Any field of the opening reported otherwise: refused.
        let honest = chain.accounts.lock().unwrap()[&seat].clone();
        for (at, len) in
            [(st::LINK_KEY, 32), (st::OWNER, 32), (st::GENESIS, 32), (st::FIRST_PK_SEED, 20), (st::FIRST_PK_ROOT, 20), (st::FIRST_EXPIRY, 8)]
        {
            let mut b = honest.clone();
            b[at] ^= 1;
            chain.accounts.lock().unwrap().insert(seat, b);
            assert_eq!(opened_link_key(&chain, &seat), Err(MpcError::Refused(SEAT_NOT_OPENED)), "offset {at} ({len} bytes)");
        }
        chain.accounts.lock().unwrap().insert(seat, honest.clone());
        // The address is what is opened: the same bytes at another address, or under another
        // program, are refused.
        chain.accounts.lock().unwrap().insert([9; 32], honest.clone());
        assert_eq!(opened_link_key(&chain, &[9; 32]), Err(MpcError::Refused(SEAT_NOT_OPENED)));
        let elsewhere = FakeChain { cluster: Cluster { program_id: [0x51; 32], ..chain.cluster }, ..FakeChain::default() };
        elsewhere.accounts.lock().unwrap().insert(seat, honest);
        assert_eq!(opened_link_key(&elsewhere, &seat), Err(MpcError::Refused(SEAT_NOT_OPENED)));
        // `seat_link_key` and `link_key_of_seat` are this check.
        assert_eq!(link_key_of_seat(&chain, &seat).unwrap(), link_key_hash(&link));
        assert_eq!(link_key_of_seat(&chain, &[9; 32]), Err(MpcError::Refused(SEAT_NOT_OPENED)));
    }

    /// sol-review-3 L1: plain HTTP only to this host, and endpoints on distinct hosts.
    #[test]
    fn rpc_endpoints_are_loopback_or_https_on_distinct_hosts() {
        assert_eq!(Endpoint::parse("127.0.0.1:8899").unwrap(), Endpoint::Loopback("127.0.0.1:8899".into()));
        assert_eq!(Endpoint::parse("http://localhost:8899/").unwrap(), Endpoint::Loopback("localhost:8899".into()));
        assert_eq!(
            Endpoint::parse("https://rpc.example.com/v1").unwrap(),
            Endpoint::Https { host: "rpc.example.com".into(), port: 443, path: "/v1".into(), roots: pqtlsn_tls::webpki::Roots::Mozilla }
        );
        assert!(Endpoint::parse("10.0.0.5:8899").is_err(), "plain HTTP off this host");
        assert!(Endpoint::parse("http://rpc.example.com:8899").is_err());
        let (c, f) = (Cluster::default(), Commitment::Finalized);
        assert!(RpcChain::new(c, &[], f).is_err(), "no source");
        assert_eq!(RpcChain::new(c, &["127.0.0.1:8899"], Commitment::Confirmed).unwrap().endpoints().len(), 1);
        assert!(RpcChain::new(c, &["127.0.0.1:8899", "127.0.0.1:8899"], f).is_err(), "the same source twice");
        assert!(RpcChain::new(c, &["127.0.0.1:8899", "localhost:8900"], f).is_err(), "two loopback validators: one host");
        assert!(RpcChain::new(c, &["https://rpc.example.com/a", "https://RPC.example.com:8443/b"], f).is_err(), "one host, two paths");
        assert_eq!(RpcChain::new(c, &["127.0.0.1:8899", "https://rpc.example.com"], f).unwrap().endpoints().len(), 2);
        assert!(RpcChain::new(c, &["https://rpc.example.com", "https://rpc.example.org"], f).is_ok());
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

    /// A seat reads only at `finalized`, whatever commitment its chain's client side was built
    /// with: an endpoint that answers only reads at `finalized` serves the view of a chain built
    /// for `confirmed` sends, and every account and slot read names `finalized`.
    #[test]
    fn the_view_reads_only_finalized() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = seen.clone();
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
                let req = String::from_utf8_lossy(&req).into_owned();
                let finalized = req.contains("\"finalized\"");
                let body = if req.contains("getGenesisHash") {
                    format!(r#"{{"jsonrpc":"2.0","result":"{}","id":1}}"#, base58(&[3; 32]))
                } else if !finalized {
                    r#"{"jsonrpc":"2.0","error":{"code":-32602,"message":"not finalized"},"id":1}"#.to_string()
                } else if req.contains("getSlot") {
                    r#"{"jsonrpc":"2.0","result":100,"id":1}"#.to_string()
                } else {
                    r#"{"jsonrpc":"2.0","result":{"context":{"slot":100},"value":null},"id":1}"#.to_string()
                };
                log.lock().unwrap().push(req);
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        let view = RpcChain::new(Cluster { program_id: [1; 32], genesis: [3; 32] }, &[addr.as_str()], Commitment::Confirmed).unwrap();
        assert_eq!(ChainView::slot(&view).unwrap(), 100);
        assert_eq!(ChainView::account(&view, &[2; 32]).unwrap(), None);
        assert_eq!(ChainView::owner(&view, &[2; 32]).unwrap(), None);
        let reads: Vec<String> = seen.lock().unwrap().iter().filter(|r| !r.contains("getGenesisHash")).cloned().collect();
        assert!(reads.len() >= 3 && reads.iter().all(|r| r.contains("\"finalized\"") && !r.contains("\"confirmed\"")), "{reads:?}");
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
            commitment: Commitment::Finalized,
            genesis_checked: OnceLock::new(),
        };
        let ours = view([3; 32]);
        assert_eq!(ours.slot().unwrap(), 100);
        assert_eq!(ours.account(&[2; 32]).unwrap(), None);
        let other = view([4; 32]);
        assert!(other.slot().is_err() && other.account(&[2; 32]).is_err());
    }

    /// A seat's release that the view does not show (confirmed on a dropped fork, or lost) is
    /// posted again, the same signature, until it does; a release that never lands is not taken
    /// for posted once its window closes.
    #[test]
    fn a_release_is_posted_again_until_it_is_seen() {
        struct Lossy<'a> {
            chain: &'a FakeChain,
            drop_first: usize,
            posts: Mutex<Vec<Vec<u8>>>,
        }
        impl Releaser for Lossy<'_> {
            fn release(&self, request: &[u8; 32], masked: &[u8; 32], sig: &[u8]) -> Result<()> {
                let mut p = self.posts.lock().unwrap();
                p.push(sig.to_vec());
                if p.len() > self.drop_first {
                    self.chain.release(request, masked, sig)
                } else {
                    Ok(())
                }
            }
        }
        let key = crate::jorts::JortsKey::generate([5; 32], [6; 20]);
        let chain = FakeChain::default();
        chain.add_seat([9; 32], [8; 32], key.public_key(), b"link key");
        let (acct, sub) = ([1; 32], [2; 32]);
        chain.register(acct, sub, 1_000, [0; 32]);
        assert!(chain.post_commitment(&acct, &sub, &[7; 32], &[4; 32], 1, &[0; 32]));
        let rel = pqtlsn_sol_wire::release::SeatRelease {
            program_id: chain.cluster.program_id,
            request: acct,
            statement_digest: [7; 32],
            resp_commit: [4; 32],
            n_records: 1,
            masked: [5; 32],
        };
        let sig = key.sign(3, &rel.digest(&pqtlsn_crypto::keccak::Keccak256), &[3; 20]).unwrap();
        let fast = Duration::from_millis(1);
        let lossy = Lossy { chain: &chain, drop_first: 2, posts: Mutex::new(Vec::new()) };
        post_until_seen(&chain, &lossy, &acct, &[5; 32], &sig, 1_000, fast, Duration::from_millis(5), Duration::from_secs(10)).unwrap();
        let posts = lossy.posts.lock().unwrap();
        assert_eq!(posts.len(), 3, "posted until the account showed it");
        assert!(posts.iter().all(|p| *p == sig), "the same journaled signature each time");
        // Never lands: refused once the view's slot is past the release window.
        let chain = FakeChain::default();
        chain.add_seat([9; 32], [8; 32], key.public_key(), b"link key");
        chain.register(acct, sub, 1_000, [0; 32]);
        assert!(chain.post_commitment(&acct, &sub, &[7; 32], &[4; 32], 1, &[0; 32]));
        *chain.slot.lock().unwrap() = 1_001;
        let never = Lossy { chain: &chain, drop_first: usize::MAX, posts: Mutex::new(Vec::new()) };
        assert!(post_until_seen(&chain, &never, &acct, &[5; 32], &sig, 1_000, fast, fast, Duration::from_secs(10)).is_err());
        // Review A6: and nothing was posted (the window is checked before the first post), nor may
        // a seat sign for it.
        assert!(never.posts.lock().unwrap().is_empty(), "no post past the release window");
        assert!(release_window_open(&chain, &acct, 1_000).is_err());
        *chain.slot.lock().unwrap() = 1_000;
        assert!(release_window_open(&chain, &acct, 1_000).is_ok(), "the last slot of the window is in it");
    }

    #[test]
    fn base58_and_rpc_parsing() {
        // The system program and a known key.
        assert_eq!(base58(&[0; 32]), "11111111111111111111111111111111");
        let token22 = base58_decode("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb").unwrap();
        assert_eq!(token22.len(), 32);
        assert_eq!(base58(&token22), "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
        assert_eq!(json_field(r#"{"result":12345,"id":1}"#, "result"), Some("12345"));
        assert_eq!(dechunk("5\r\nhello\r\n0\r\n\r\n").as_deref(), Some("hello"));
    }

    /// The digest a seat computes of the request it checked is the one the program recomputes from
    /// the template's bytes a request account stores (design row 6).
    #[test]
    fn the_seats_template_digest_is_the_programs() {
        use pqtlsn_tls::request::{encode_template, template_digest};
        for (text, private) in [(&b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"[..], vec![]), (b"GET /?k=0000 HTTP/1.1\r\n\r\n", vec![8..12])] {
            let enc = encode_template(text, &private);
            assert_eq!(template_digest(&enc), pqtlsn_wire::digest::template_digest(&pqtlsn_crypto::keccak::Keccak256, &enc));
        }
    }

    // ---- A chain seat's hold, as a session drives it (`SeatHold`): the plan's attacks A5, A8
    // and sol-review F1, F2, F7.

    const ACCT: [u8; 32] = [0xac; 32];
    const SUBMITTER: [u8; 32] = [0x5b; 32];
    const SEAT: [u8; 32] = [0x5e; 32];
    const OWNER: [u8; 32] = [0xa0; 32];

    /// The context of a session for request account [`ACCT`] of the default cluster, submitted
    /// by [`SUBMITTER`].
    fn acct_context() -> [u8; 32] {
        session_context(&Cluster::default(), &ACCT, &SUBMITTER)
    }

    /// A deferred statement message for request account [`ACCT`], session `sid`, server `a.test`.
    fn message(sid: u8) -> Vec<u8> {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        let st = pqtlsn_mpc::quorum::Statement {
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix: pqtlsn_mpc::quorum::unix_now(),
            server_name: "a.test".to_string(),
            server_key: [4; 32],
            req_commit: [5; 32],
            sats_commitment: [7; 32],
            seat_keys: [0; 32],
            request_template: [8; 32],
            context: acct_context(),
            part: pqtlsn_mpc::quorum::Part::Shared {
                hello_hash: vec![1; 32],
                handshake_hash: vec![2; 32],
                server_handshake_traffic_secret: vec![3; 32],
                release: pqtlsn_wire::statement::Release::Deferred { pad_commit: [6; 32] },
            },
        };
        pqtlsn_mpc::quorum::signed_message(
            &[sid; 32],
            1,
            1,
            pqtlsn_mpc::session::Engine::Asymmetric,
            pqtlsn_mpc::relay::RequestBinding::Prover,
            pqtlsn_mpc::keyupdate::RequestSplit::Joint,
            &[[9; 32]],
            &st,
        )
    }

    /// A chain with the seat at [`SEAT`] (owner [`OWNER`], release key `pk`, link key `link`) and
    /// request [`ACCT`] claimed by [`SUBMITTER`]; and the seat's rule.
    fn seat_on_chain(key: Arc<dyn ReleaseKey>, link: &[u8]) -> (Arc<FakeChain>, ChainSeat) {
        let chain = Arc::new(FakeChain::default());
        chain.add_seat(SEAT, OWNER, key.public_key(), link);
        chain.register(ACCT, SUBMITTER, 1_000, [0; 32]);
        let seat = ChainSeat {
            kind: SeatKind::Daemon,
            view: chain.clone(),
            poll: Duration::from_millis(1),
            timeout: Duration::from_millis(300),
            releaser: chain.clone(),
            owner: OWNER,
            min_seat_fee: 0,
            release_key: key,
            prover_accounts: None,
        };
        (chain, seat)
    }

    fn jorts_seat() -> Arc<crate::release_key::JortsSeat> {
        Arc::new(crate::release_key::JortsSeat::new(crate::jorts::JortsKey::generate([0x33; 32], [1; 20]), None).unwrap())
    }

    /// The chain's commitment to statement `m` for [`ACCT`]: response commitment `[0x77; 32]`, one
    /// record, pad `[0x11; 32]`.
    fn commit(chain: &FakeChain, m: &[u8]) -> [u8; 32] {
        let digest = pqtlsn_mpc::quorum::statement_digest(m).unwrap();
        assert!(chain.post_commitment(&ACCT, &SUBMITTER, &digest, &[0x77; 32], 1, &[0x11; 32]));
        digest
    }

    /// Coordinator #9752 and sol-review F1/F2: after the commitment for its own statement the seat
    /// posts its own release, signed by its release key over the commitment it read (statement
    /// digest, response commitment, record count) and its masked secret, once.
    fn the_hold_releases_after_the_commitment_over_what_it_read(key: Arc<dyn ReleaseKey>) {
        let link = b"the seat's link key".to_vec();
        let (chain, seat) = seat_on_chain(key.clone(), &link);
        let mut hold = seat.hold_for(ACCT, link);
        let m = message(1);
        assert!(hold.committed(&m).is_err(), "nothing committed yet");
        let digest = commit(&chain, &m);
        assert!(hold.committed(&message(2)).is_err(), "another statement than the committed one");
        hold.committed(&m).unwrap();
        hold.release(&m, &[0x22; 32]).unwrap();
        let posted = chain.releases.lock().unwrap().clone();
        assert_eq!(posted.len(), 1);
        let (req, masked, sig) = &posted[0];
        assert_eq!((*req, *masked), (ACCT, [0x22; 32]));
        let rel = pqtlsn_sol_wire::release::SeatRelease {
            program_id: chain.cluster.program_id,
            request: ACCT,
            statement_digest: digest,
            resp_commit: [0x77; 32],
            n_records: 1,
            masked: [0x22; 32],
        };
        let h = pqtlsn_crypto::keccak::Keccak256;
        assert_eq!(pqtlsn_sol_wire::jorts::verify(&h, &key.public_key(), &rel.digest(&h), sig.as_slice().try_into().unwrap()), Some(0));
        assert!(hold.release(&m, &[0x22; 32]).is_err(), "a seat releases once per session");
    }

    #[test]
    fn the_hold_releases_after_the_commitment_over_what_it_read_with_its_key_in_process() {
        the_hold_releases_after_the_commitment_over_what_it_read(jorts_seat());
    }

    /// The same with the release key in the seat's signer process: the hold hands the signer the
    /// statement message, which the signer's own policy reads.
    #[cfg(unix)]
    #[test]
    fn the_hold_releases_after_the_commitment_over_what_it_read_with_its_key_in_the_signer() {
        use pqtlsn_mpc::signer::{bind_socket, my_uid, serve_signer, RemoteSigner, Signer, SignerPolicy};
        use std::os::unix::fs::PermissionsExt;
        let d = std::path::PathBuf::from("/tmp").join(format!("pqs-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        // The signer reads the chain itself: the same request account, on its own view of it.
        let key = crate::release_key::JortsSeat::new(crate::jorts::JortsKey::generate([0x33; 32], [1; 20]), None).unwrap();
        let pk = key.public_key();
        let link = b"the seat's link key".to_vec();
        let (chain, seat) = seat_on_chain(Arc::new(ProbeKey(pk)), &link);
        let ext = crate::signer::JortsExtension::new(key, chain.clone()).with_commit_wait(Duration::from_millis(300));
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let signer =
            Arc::new(Signer::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[3; 32]), policy, None).unwrap().with_extension(Arc::new(ext)));
        let listener = bind_socket(&d.join("s")).unwrap();
        let me = my_uid();
        std::thread::spawn(move || serve_signer(&listener, &signer, &[me], 8));
        let remote = crate::signer::RemoteReleaseKey::of(Arc::new(RemoteSigner::connect(&d.join("s"), me).unwrap())).unwrap().unwrap();
        let seat = ChainSeat { release_key: Arc::new(remote), ..seat };
        let mut hold = seat.hold_for(ACCT, link);
        let m = message(1);
        commit(&chain, &m);
        hold.committed(&m).unwrap();
        hold.release(&m, &[0x22; 32]).unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A release key that only names its public key.
    struct ProbeKey([u8; pqtlsn_sol_wire::jorts::PK_LEN]);

    impl ReleaseKey for ProbeKey {
        fn public_key(&self) -> [u8; pqtlsn_sol_wire::jorts::PK_LEN] {
            self.0
        }
        fn release(&self, _: &[u8], _: &pqtlsn_sol_wire::release::SeatRelease) -> Result<Vec<u8>> {
            Err(MpcError::Refused("a probe signs nothing"))
        }
    }

    /// sol-review F7: a seat releases only for a request whose seat holds its own key and owner,
    /// and names its link key (the seat account may change after admission); A8: a commitment
    /// that is posted but never finalized, or a request past its deadline, releases nothing.
    #[test]
    fn the_hold_releases_nothing_for_another_seat_or_without_a_final_commitment_in_time() {
        let link = b"the seat's link key".to_vec();
        for (other_owner, other_link) in [(true, false), (false, true)] {
            let key = jorts_seat();
            let (chain, seat) = seat_on_chain(key.clone(), &link);
            let mut hold = seat.hold_for(ACCT, link.clone());
            let m = message(1);
            commit(&chain, &m);
            hold.committed(&m).unwrap();
            let owner = if other_owner { [0xee; 32] } else { OWNER };
            let l: &[u8] = if other_link { b"another link key" } else { &link };
            chain.add_seat(SEAT, owner, key.public_key(), l);
            assert!(hold.release(&m, &[0x22; 32]).is_err());
            assert!(chain.releases.lock().unwrap().is_empty());
            assert_eq!(key.remaining(), 1024, "no leaf spent");
        }
        let (chain, seat) = seat_on_chain(jorts_seat(), &link);
        *chain.never_finalize.lock().unwrap() = true;
        let m = message(1);
        commit(&chain, &m);
        assert!(seat.hold_for(ACCT, link.clone()).committed(&m).is_err(), "posted, never finalized");
        let (chain, seat) = seat_on_chain(jorts_seat(), &link);
        *chain.slot.lock().unwrap() = 1_000;
        assert!(seat.hold_for(ACCT, link).committed(&message(1)).is_err(), "past the deadline");
    }

    /// Item 6 and review K9: a chain seat admits a deferred session only for a claimed request,
    /// proven by its submitter's Solana signature on the session id; under `prover_accounts` only
    /// for a listed prover key and only for requests claimed by the Solana key listed with it; only
    /// for a session the table serves for the request's policy; and prepares only for listed keys.
    /// Spec stage 3: only when the session's context is the hash of this seat's program and
    /// genesis, the request named and its submitter; a context naming another program, genesis,
    /// request or submitter is refused before any work.
    #[test]
    fn a_chain_seat_admits_only_a_proven_listed_submitters_open_request_under_its_context() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::release::{Admission, DeferredSeat};
        use pqtlsn_mpc::session::{Config, Mode};
        use pqtlsn_sol_wire::context::Admission as Block;
        let link = b"the seat's link key".to_vec();
        let (chain, seat) = seat_on_chain(jorts_seat(), &link);
        let (my_seed, their_seed) = ([5u8; 32], [6u8; 32]);
        let (mine, theirs) = (solana_address(&my_seed), solana_address(&their_seed));
        chain.register([9; 32], mine, 1_000, [0; 32]);
        chain.register([8; 32], theirs, 1_000, [0; 32]);
        let prover = [7u8; 32];
        let seat = ChainSeat { prover_accounts: Some(vec![(prover, mine)]), ..seat };
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        let sid = [0x51; 32];
        let cluster = chain.cluster;
        let admit_with = |proof: &[u8], context: [u8; 32], prover: &[u8; 32], cfg: Config| {
            let c = Config { context, ..cfg };
            seat.admit(&Admission { cfg: &c, sid: &sid, prover_key: prover, seat_key: &link, proof }).map(|(_, charged)| charged).map_err(|v| v.name)
        };
        let admit = |request: [u8; 32], context: [u8; 32], prover: &[u8; 32], seed: &[u8; 32], cfg: Config| {
            admit_with(&Block { request, submitter_sig: submitter_proof(seed, &sid) }.to_bytes(), context, prover, cfg)
        };
        let ctx = |request: [u8; 32], submitter: [u8; 32]| session_context(&cluster, &request, &submitter);
        let ok = ctx([9; 32], mine);
        assert_eq!(admit([3; 32], ctx([3; 32], mine), &prover, &my_seed, cfg), Err("request not open"), "no such request");
        assert_eq!(admit([9; 32], ok, &prover, &their_seed, cfg), Err("submitter not proven"), "another key's signature");
        let sig = submitter_proof(&my_seed, &sid);
        assert_eq!(admit_with(&sig, ok, &prover, cfg), Err("submitter not proven"), "a signature without the request's address");
        for (context, what) in [
            (session_context(&Cluster { program_id: [0x77; 32], ..cluster }, &[9; 32], &mine), "another program"),
            (session_context(&Cluster { genesis: [0x77; 32], ..cluster }, &[9; 32], &mine), "another genesis"),
            (ctx([8; 32], mine), "another request"),
            (ctx([9; 32], theirs), "another submitter"),
            ([9; 32], "the bare request address"),
        ] {
            assert_eq!(admit([9; 32], context, &prover, &my_seed, cfg), Err("context not the request's"), "{what}");
        }
        assert_eq!(admit([8; 32], ctx([8; 32], theirs), &prover, &their_seed, cfg), Err("prover not the request's submitter"), "another key's claim");
        assert_eq!(admit([9; 32], ok, &[3; 32], &my_seed, cfg), Err("prover not the request's submitter"), "an unlisted prover key");
        let aes = Config { suite: CipherSuite::Aes128GcmSha256, ..cfg };
        assert_eq!(admit([9; 32], ok, &prover, &my_seed, aes), Err("ChainSuite"), "a session the table never serves");
        assert_eq!(admit([9; 32], ok, &prover, &my_seed, cfg), Ok(Some(mine)), "charged to the submitter");
        assert_eq!(seat.prepares_for(&prover), Some(true));
        assert_eq!(seat.prepares_for(&[3; 32]), Some(false));
        for name in ["prover not the request's submitter", "context not the request's", "ChainSuite", "ShapeMismatch"] {
            assert!(seat.verdicts().iter().any(|v| v.name == name), "{name}");
        }
        // The prover's side: it names its request and proves its submitter for a session under its
        // own request's context only.
        let p = ChainProver { view: chain.clone(), committer: chain.clone(), submitter: my_seed, request: [9; 32] };
        assert_eq!(p.context(), ok);
        assert!(p.admission(&Config { context: ctx([8; 32], mine), ..cfg }, &sid).is_err(), "another request's context");
        let block = p.admission(&Config { context: ok, ..cfg }, &sid).unwrap();
        assert_eq!(admit_with(&block, ok, &prover, cfg), Ok(Some(mine)));
    }

    /// System read F10: what `Seal` takes, which a chain seat and prover admit before the response
    /// check works on it: application-data records tiling at most the largest buffer (four full
    /// records fit, five do not), and nothing else.
    #[test]
    fn only_records_seal_takes_are_sealable() {
        let full = |ty: u8| {
            let len = (1usize << 14) + 1 + 16;
            let mut r = vec![ty, 3, 3, (len >> 8) as u8, len as u8];
            r.resize(5 + len, 0x5a);
            r
        };
        assert!(sealable(&vec![full(23); 4]), "four fit");
        assert!(!sealable(&vec![full(23); 5]), "more than the largest buffer");
        assert!(!sealable(&[full(22)]), "not application data");
    }

    #[test]
    fn registration_and_commitment_rules() {
        let chain = FakeChain::default();
        *chain.slot.lock().unwrap() = 100;
        let (acct, sub) = ([1; 32], [2; 32]);
        // Each refusal names its cause: an account not yet finalized is not an account of another
        // layout.
        let why = |a: &[u8; 32]| check_registered(&chain, a).unwrap_err();
        assert_eq!(why(&acct), NotServable::Absent { request: acct });
        assert!(why(&acct).to_string().ends_with("no account at finalized commitment yet (not created, closed, or not yet finalized)"));
        chain.accounts.lock().unwrap().insert([4; 32], vec![0; 64]);
        assert_eq!(why(&[4; 32]), NotServable::Layout { request: [4; 32] });
        chain.register(acct, sub, 200, [0; 32]);
        assert!(check_registered(&chain, &acct).is_ok());
        chain.register([3; 32], sub, 100, [0; 32]);
        assert_eq!(why(&[3; 32]), NotServable::PastDeadline { request: [3; 32], deadline: 100, slot: 100 });
        chain.accounts.lock().unwrap().get_mut(&[3; 32]).unwrap()[request::STATE] = request::FULFILLED;
        assert!(why(&[3; 32]).to_string().ends_with("is FULFILLED: a session runs only for a CLAIMED request"));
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
