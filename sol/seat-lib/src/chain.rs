//! Chain-ordered release (the notary's deferred release, [`pqtlsn_wire::table::Release::Deferred`]):
//! a request's serving seat endorses the session's statement, the prover commits it with the
//! response on a Solana cluster in one instruction, and the seat releases its masked secret
//! `SATS_0 xor pad` only after it sees that commitment, its own, at `finalized`. The chain
//! witnesses the order, so the seat never sees, relays or vouches for the response, and a Solana
//! program opens it itself from the revealed secret.
//!
//! The session's context ([`pqtlsn_mpc::session::Config::context`]) is
//! [`pqtlsn_sol_wire::context::context`] of the program, the cluster's genesis, the request
//! account, the submitter that will commit and the serving seat ([`session_context`]); the
//! prover's admission block names the request and the submitter and carries the submitter's
//! signature on the session id ([`pqtlsn_sol_wire::context::Admission`]).
//!
//! A seat reads the chain through [`ChainView`]: tests use [`FakeChain`]; a daemon uses
//! [`RpcChain`], a JSON-RPC client of the endpoints the seat's operator chooses (each a validator
//! on its own host, or HTTPS), every read requiring at least `min_agree` endpoints (all configured
//! endpoints by default) to answer and agree, at `finalized` commitment.
//!
//! The seat signs one [`Endorsement`] per session, with a release lock only it can open, and
//! releases by revealing the lock's token once the request is committed with exactly that
//! endorsement: its statement, its seat, its lock. It signs no second lock for a statement
//! ([`crate::release_key::JortsSeat`]).
//!
//! What a seat requires, and which attack of the plan each check answers:
//!
//! * before it runs a session for request account `A` ([`check_registered`]): `A` is an open
//!   request of the program the seat watches, before its deadline, that lists this seat and allows
//!   the submitter the admission names (the requester in self mode, the named prover, or anyone);
//!   the submitter's signature on the session id; the session's context is the hash of this seat's
//!   program and genesis, `A`, the submitter and this seat ([`session_context`]);
//! * the configuration (`Config::check`): the authenticated engine, or the two-party
//!   garble-then-prove engine, with the key exchange shared; the request joint, sent by the prover
//!   (A1, A3); a session sol-pqtlsn's table serves for the request's policy and this seat's kind
//!   ([`pqtlsn_sol_wire::policy`]);
//! * at the endorsement: `A` read again at finalized is still open to this session, the
//!   statement signs the context above, and this seat's key outlives the release window of the
//!   commit-by slot it signs ([`commit_window`], sized to the records it endorses);
//! * before releasing ([`wait_committed`]): the account, this instance of it, holds this seat, the
//!   digest of the very statement it endorsed, the records' `R`, its lock and its commit-by slot;
//!   a commitment of any other session of this instance ends the hold with [`OTHER_COMMITMENT`],
//!   and the hold gives up only once a finalized slot at or past its commit-by slot was read
//!   before an account that does not hold its commitment;
//! * the seat account at this seat's address holds its own Jorts key, owner and link key
//!   ([`check_seat`]), so a requester cannot list a seat that pays the seat fee to another.
//!
//! Under the garble-then-prove engine the notary opens its inputs and checks the proof only after
//! the commitment, and releases only if the proof verifies.

use crate::release_key::{Journal, Journaled, ReleaseJournal, ReleaseKey};
use pqtlsn_crypto::platform::{sleep, Duration, Instant};
use pqtlsn_mpc::error::{MpcError, Result};
pub use pqtlsn_mpc::release::OTHER_COMMITMENT;
use pqtlsn_mpc::release::{Admission, DeferredProver, DeferredSeat, Refusal, SeatHold, Verdict};
use pqtlsn_sol_wire::account::request;
use pqtlsn_sol_wire::context::SUBMITTER_DOMAIN;
use pqtlsn_sol_wire::fees::{Asked, Floors};
use pqtlsn_sol_wire::policy::{self, SeatKind};
use pqtlsn_sol_wire::release::{Endorsement, ENDORSEMENT_LEN};
use pqtlsn_sol_wire::timing::FINALITY_SLOTS;
use pqtlsn_wire::statement::SHARED_LEN as STATEMENT_LEN;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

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

/// The session context of request account `request` of the program and cluster `cluster`, to be
/// committed by the Solana key `submitter` and served by the seat account `seat`:
/// [`pqtlsn_sol_wire::context::context`], what `Config::context` is for the session and what
/// `Commit` requires the statement to sign.
#[must_use]
pub fn session_context(cluster: &Cluster, request: &[u8; 32], submitter: &[u8; 32], seat: &[u8; 32]) -> [u8; 32] {
    pqtlsn_sol_wire::context::context(&pqtlsn_crypto::keccak::Keccak256, &cluster.program_id, &cluster.genesis, request, submitter, seat)
}

/// The Solana address (Ed25519 public key) of the secret seed `seed`.
#[must_use]
pub fn solana_address(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// What the prover's one `Commit` carries ([`pqtlsn_sol_wire::ix::COMMIT`]), besides the key that
/// signs it (the committer's own).
#[derive(Clone, Copy, Debug)]
pub struct Submission<'a> {
    pub request: [u8; 32],
    /// The serving seat: one of the request's seats, the one whose endorsement this is.
    pub seat: [u8; 32],
    /// The session's statement (kind 2, or kind 4 for a sealed request).
    pub statement: &'a [u8; STATEMENT_LEN],
    /// The seat's endorsement as the buffer holds it: the release lock, the commit-by slot, then
    /// the seat's Jorts signature over [`Endorsement::digest`] ([`Endorsement::in_buffer`]).
    pub endorsement: &'a [u8; ENDORSEMENT_LEN],
    /// What the seat signed, as the prover checked it ([`check_endorsement`]): its `resp_commit`
    /// is `R`, [`pqtlsn_mpc::quorum::deferred_response_commitment`] of `records`, and the
    /// commitment must land strictly before its `commit_by`.
    pub endorsed: Endorsement,
    /// The response records as received.
    pub records: &'a [Vec<u8>],
    /// The pad and salt that open the statement's [`pqtlsn_mpc::quorum::pad_commitment`], or for
    /// a sealed request the pad sealed to its recipient ([`seal_pad`]).
    pub opening: crate::commit::Opening,
}

/// The pad of a sealed request's session, sealed to the request's recipient `recipient` (an Ed25519
/// public key: an ordinary Solana address) for the request `request` of `program` at its instance
/// `instance`, bound to the statement whose digest is `statement_digest`
/// (`pqtlsn_sol_wire::release::sealed_pad_info` and the digest as HPKE's info and aad,
/// `pqtlsn_crypto::sealed`). `None` for a recipient that is no Ed25519 key with a secret (off the
/// curve, of small order, outside the prime-order subgroup): a box to it would be lost.
#[must_use]
pub fn seal_pad(
    program: &[u8; 32],
    request: &[u8; 32],
    instance: u64,
    recipient: &[u8; 32],
    statement_digest: &[u8; 32],
    pad: &[u8; 32],
) -> Option<[u8; request::SEALED_PAD_LEN]> {
    let pk = pqtlsn_crypto::sealed::ed25519_public_to_x25519(recipient)?;
    let info = pqtlsn_sol_wire::release::sealed_pad_info(program, request, instance);
    pqtlsn_crypto::sealed::seal(&pk, &info, statement_digest, pad)?.try_into().ok()
}

/// The pad a sealed request's box holds, opened by its recipient: `seed` is the recipient's Ed25519
/// seed (the first 32 bytes of a Solana keypair), converted to its X25519 secret
/// ([`pqtlsn_crypto::sealed::ed25519_seed_to_x25519`]). `None` if the box is not one to this key for
/// this request, instance and statement.
#[must_use]
pub fn open_sealed_pad(
    program: &[u8; 32],
    request: &[u8; 32],
    instance: u64,
    seed: &[u8; 32],
    statement_digest: &[u8; 32],
    sealed_pad: &[u8],
) -> Option<[u8; 32]> {
    let sk = pqtlsn_crypto::sealed::ed25519_seed_to_x25519(seed);
    let info = pqtlsn_sol_wire::release::sealed_pad_info(program, request, instance);
    pqtlsn_crypto::sealed::open(&sk, &info, statement_digest, sealed_pad)?.try_into().ok()
}

/// How the prover gets its commitment on-chain: as the submitter, upload the endorsement and the
/// records into its buffer for the request, then post the one `Commit`; return once the request
/// shows this commitment (this submitter, this seat, this statement, this lock) at the committer's
/// view, and an error once it shows another.
///
/// # Seam contract: prover to chain
///
/// *The prover guarantees:* the statement it commits is the one its seat endorsed, for a session
/// sol-pqtlsn's table has for the request's policy ([`policy::serve`], checked before it dialed),
/// and the endorsement verifies under the seat's current key on an unused leaf
/// ([`check_endorsement`], before anything is sent); the buffer holds the response records as
/// received; the pad and salt open the statement's pad commitment.
///
/// *The program assumes none of it:* at `Commit` it checks the request is open and the submitter
/// allowed, the seat listed and live, the statement kind 2 under [`session_context`] for this
/// submitter and seat, the request's server and template and a session [`policy::serve`] takes,
/// recent; the pad; the records' tiling and `R`; and the seat's endorsement on an unused leaf.
///
/// *A breach is caught by* `sol/client/tests/matrix.rs`: `run` drives this trait onto the real
/// program for every supported policy, after which the receipt verifies against the account;
/// `backstop` sends the statement of each refused session and requires `Commit` to refuse it.
pub trait Committer: Send + Sync {
    fn commit(&self, s: &Submission<'_>) -> Result<()>;
}

/// How a seat posts its release: `Release { masked, token }` for request account `request`,
/// returning once the transaction is confirmed (the program checks everything; a release that
/// does not land is posted again, the same bytes, [`post_until_seen`]).
///
/// # Seam contract: seat to chain
///
/// *The seat guarantees:* the token is revealed once the request shows this seat's own
/// commitment at finalized ([`wait_committed`]), and never otherwise.
///
/// *The program guarantees the seat:* a release counts only with the token of the stored lock
/// and a masked secret that opens the statement's secret commitment, and `Settle` pays the seat
/// fee for it.
///
/// *A breach is caught by* `sol/client/tests/matrix.rs` `run`: for every supported policy the
/// session's release lands on the real program, the account then holds the session's statement
/// digest in RELEASED, and `Settle` pays the seat exactly its fee.
pub trait Releaser: Send + Sync {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], token: &[u8; 32]) -> Result<()>;
}

/// The fields of a request account a seat reads ([`pqtlsn_sol_wire::account::request`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    pub state: u8,
    /// The escrow was paid out: nothing more is taken, a release included.
    pub settled: bool,
    /// Who created the request ([`request::REQUESTER`]): a seat serves its key first.
    pub requester: [u8; 32],
    /// The serving seat ([`request::SEAT`]): zero until `Commit`.
    pub seat: [u8; 32],
    /// The seats the request lists ([`request::SEATS`]), `n_seats` of them, then zeros.
    pub seats: [[u8; 32]; request::MAX_SEATS],
    pub n_seats: u8,
    /// The key that committed ([`request::SUBMITTER`]): zero until `Commit`.
    pub submitter: [u8; 32],
    pub template: [u8; 32],
    pub statement_digest: [u8; 32],
    pub resp_commit: [u8; 32],
    /// The serving seat's release lock ([`request::RELEASE_LOCK`]), set at `Commit`.
    pub release_lock: [u8; 32],
    pub n_records: u32,
    /// Which instance of the request at its address this is ([`request::CREATED_SLOT`]): what an
    /// endorsement names, so it commits no later request made at the same address.
    pub instance: u64,
    pub deadline_slot: u64,
    pub commit_slot: u64,
    /// The serving seat's commit-by slot as its endorsement signed it ([`request::COMMIT_BY`]),
    /// set at `Commit`: the release window ends at [`request::release_end`] of it.
    pub commit_by: u64,
    /// How many queries the request asks ([`request::N_QUERIES`]): [`Registration::policy`] reads
    /// only a count the program takes.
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
    /// The engines whose sessions may commit the request ([`request::ENGINES`]), part of its
    /// policy: under [`request::ENGINES_AUTHENTICATED_ONLY`] a seat refuses an asymmetric session at
    /// its hello.
    pub engines: u8,
    /// The listed seats struck from the request ([`request::STRUCK`], bit `i` for `seats[i]`):
    /// `Reopen` strikes a seat that did not release an attempt by its release end; a struck seat serves the request no
    /// more.
    pub struck: u8,
    /// The attempt the request is open for or committed in ([`request::ATTEMPT`]): an endorsement
    /// names it, so it commits no later attempt.
    pub attempt: u32,
    /// The length of a pool request's template in its template buffer ([`request::TEMPLATE_LEN`]),
    /// what the seat's per-kB floor prices; 0 in self mode.
    pub template_len: u16,
    /// The requests the session sends ([`request::N_REQUESTS`]) and the response limits the
    /// request declares ([`request::MAX_RESPONSE_RECORDS`], [`request::MAX_RESPONSE_BYTES`]): what
    /// the session must run with, and what the seat's floor prices.
    pub n_requests: u8,
    pub max_response_records: u16,
    pub max_response_bytes: u32,
    /// The suite the request declares ([`request::SUITE`], the low byte of its code point): the
    /// one a session for it runs ([`Registration::configure`], `policy::Rule::DeclaredSuite`) and
    /// the one its floor prices.
    pub suite: u8,
    /// Who can read the answer ([`request::ANSWER`]), part of the policy: a sealed request is
    /// served only by a sealed session, and its prover seals its pad to [`Self::recipient`].
    pub answer: u8,
    /// A sealed request's recipient ([`request::RECIPIENT`]), an Ed25519 public key; zero for a
    /// public one.
    pub recipient: [u8; 32],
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
        let mut seats = [[0u8; 32]; request::MAX_SEATS];
        for (i, s) in seats.iter_mut().enumerate() {
            *s = at(b, request::SEATS + 32 * i)?;
        }
        Some(Self {
            state: *b.get(request::STATE)?,
            settled: *b.get(request::SETTLED)? != 0,
            requester: at(b, request::REQUESTER)?,
            seat: at(b, request::SEAT)?,
            seats,
            n_seats: *b.get(request::N_SEATS)?,
            submitter: at(b, request::SUBMITTER)?,
            template: at(b, request::TEMPLATE)?,
            statement_digest: at(b, request::STATEMENT_DIGEST)?,
            resp_commit: at(b, request::RESP_COMMIT)?,
            release_lock: at(b, request::RELEASE_LOCK)?,
            n_records: u32::from_le_bytes(at(b, request::N_RECORDS)?),
            instance: u64::from_le_bytes(at(b, request::CREATED_SLOT)?),
            deadline_slot: u64::from_le_bytes(at(b, request::DEADLINE_SLOT)?),
            commit_slot: u64::from_le_bytes(at(b, request::COMMIT_SLOT)?),
            commit_by: u64::from_le_bytes(at(b, request::COMMIT_BY)?),
            n_queries: *b.get(request::N_QUERIES)?,
            seat_fee: u64::from_le_bytes(at(b, request::SEAT_FEE)?),
            check: request::check(b)?,
            mode: *b.get(request::MODE)?,
            prover_pay: request::prover_pay(b)?,
            engines: *b.get(request::ENGINES)?,
            struck: *b.get(request::STRUCK)?,
            attempt: u32::from_le_bytes(at(b, request::ATTEMPT)?),
            template_len: u16::from_le_bytes(at(b, request::TEMPLATE_LEN)?),
            n_requests: *b.get(request::N_REQUESTS)?,
            max_response_records: u16::from_le_bytes(at(b, request::MAX_RESPONSE_RECORDS)?),
            max_response_bytes: u32::from_le_bytes(at(b, request::MAX_RESPONSE_BYTES)?),
            suite: *b.get(request::SUITE)?,
            answer: *b.get(request::ANSWER)?,
            recipient: at(b, request::RECIPIENT)?,
        })
    }

    /// What of the request its fees price: its template's length, whether it is checked, its
    /// count of requests, its response limits and its declared suite.
    #[must_use]
    pub fn asked(&self) -> Asked {
        Asked {
            template_len: usize::from(self.template_len),
            checked: self.check & request::CHECK_TAGS != 0,
            requests: self.n_requests,
            max_records: self.max_response_records,
            max_bytes: self.max_response_bytes,
            suite: self.suite,
        }
    }

    /// Set `cfg` to run this request: the release order its answer kind takes
    /// ([`policy::Answer::release`]: deferred for a public answer, sealed for a sealed one), its
    /// count of requests, its response limits, and the relay ceiling those limits need
    /// ([`pqtlsn_mpc::session::response_ceiling`]). What every prover's session for it runs with
    /// (`pqtlsn-sol ask`, `prover run`, a session prepared ahead or held warm, whose class names
    /// [`Self::release`]); its limits are what [`Self::runs`] holds a seat's session to (the
    /// release order the seat's verdict holds it to, `AnswerRelease`). An answer byte this
    /// build does not know leaves the release order as it was; the request's verdict then refuses
    /// it ([`UNKNOWN_POLICY`]).
    pub fn configure(&self, cfg: &mut pqtlsn_mpc::session::Config) {
        if let Some(release) = self.release() {
            cfg.release = release;
        }
        if let Some(suite) = self.cipher_suite() {
            cfg.suite = suite;
        }
        configure(cfg, self.n_requests, self.max_response_records, self.max_response_bytes);
    }

    /// The suite a session for this request runs: the one it declares, or `None` for a byte that
    /// names no suite.
    #[must_use]
    pub const fn cipher_suite(&self) -> Option<pqtlsn_crypto::tls13::CipherSuite> {
        pqtlsn_crypto::tls13::CipherSuite::from_id(0x1300 | self.suite as u16)
    }

    /// The release order a session for this request runs ([`policy::Answer::release`] of its
    /// answer kind), or `None` for an answer byte this build does not know.
    #[must_use]
    pub fn release(&self) -> Option<pqtlsn_wire::table::Release> {
        policy::Answer::from_byte(self.answer).map(policy::Answer::release)
    }

    /// Whether a session under `cfg` runs exactly this request's count of requests and response
    /// limits, with the relay ceiling they need: the read stops where the program computes the
    /// crossing ([`pqtlsn_wire::records::over_limit`] against the account's limits), and the seat
    /// books memory for no more ([`Self::configure`]).
    #[must_use]
    pub fn runs(&self, cfg: &pqtlsn_mpc::session::Config) -> bool {
        let mut want = *cfg;
        self.configure(&mut want);
        (cfg.requests, cfg.max_response_records, cfg.max_response_bytes, cfg.max_response_len)
            == (want.requests, want.max_response_records, want.max_response_bytes, want.max_response_len)
    }

    /// Whether `records`, as a prover would commit them for this request, are ones `Commit`
    /// takes: they tile, and against the request's limits they are within or end at the record
    /// that crosses one ([`pqtlsn_wire::records::Over::Crossed`]); never records past it.
    #[must_use]
    pub fn sealable(&self, records: &[Vec<u8>]) -> bool {
        use pqtlsn_wire::records::{over_limit, tile, Over};
        let buf = records.concat();
        tile(&buf).is_some()
            && !matches!(over_limit(records.iter().map(Vec::len), u32::from(self.max_response_records), self.max_response_bytes), Over::Past)
    }

    /// Whether `seat` is one of the request's listed seats and struck from it.
    #[must_use]
    pub fn struck(&self, seat: &[u8; 32]) -> bool {
        self.seats[..usize::from(self.n_seats).min(request::MAX_SEATS)].iter().position(|s| s == seat).is_some_and(|i| self.struck & (1 << i) != 0)
    }

    /// The request's policy on the axes of sol-pqtlsn's table ([`policy::Request`]); `None` for
    /// bytes no axis has, or a number of queries the program never takes.
    #[must_use]
    pub fn policy(&self) -> Option<policy::Request> {
        let p = policy::Request::of(self.mode, self.check, self.prover_pay, self.engines, self.answer, self.suite)?;
        (1..=request::MAX_QUERIES as u8).contains(&self.n_queries).then_some(p)
    }

    /// The verdict on a session under `cfg` for this request, by the table every component shares
    /// ([`policy::serve`]: the program applies it to the statement at `Commit`, so a seat that
    /// admits a session by it never works for a statement the program refuses): `Err` with the
    /// name of the rule that refuses it (the verdict a seat's hello sends) and its message.
    /// Nothing is forced on the requester: a seat refuses a session the request's policy does not
    /// take, before any work, and a prover a request it would commit unchecked.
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

    /// `Commit` took a commitment: the serving seat is recorded (whatever happened since).
    #[must_use]
    pub fn committed(&self) -> bool {
        self.state != request::OPEN && self.seat != [0; 32]
    }

    /// The seat's release is on-chain: it alone moves a committed request on (to RELEASED, or a
    /// sealed one to SEALED), and nothing else concludes it.
    #[must_use]
    pub fn released(&self) -> bool {
        (request::RELEASED..=request::NO_ANSWER).contains(&self.state) || matches!(self.state, request::FAULTED | request::SEALED)
    }
}

/// Set `cfg` to run a request of `n_requests` requests declaring the response limits
/// `max_response_records` and `max_response_bytes`, with the relay ceiling those limits need
/// ([`pqtlsn_mpc::session::response_ceiling`]): [`Registration::configure`] of such a request, and
/// what a client that has not made the request yet sizes its session by (a keeper's batch, by the
/// memory a seat books for it, `pqtlsn_mpc::daemon::session_memory`).
pub fn configure(cfg: &mut pqtlsn_mpc::session::Config, n_requests: u8, max_response_records: u16, max_response_bytes: u32) {
    cfg.requests = n_requests;
    cfg.max_response_records = u32::from(max_response_records);
    cfg.max_response_bytes = max_response_bytes;
    cfg.max_response_len = pqtlsn_mpc::session::response_ceiling(u32::from(max_response_records), max_response_bytes);
}

/// The verdicts a chain seat sends of its own, before sol-pqtlsn's rules ([`policy::Rule`]).
const OWN_VERDICTS: [Verdict; 15] = [
    Verdict { name: UNKNOWN_POLICY.0, why: UNKNOWN_POLICY.1 },
    Verdict { name: "request not open", why: "the request account is not open before its deadline on the chain the notary watches" },
    Verdict { name: "seat not listed", why: "the request does not list this notary's seat" },
    Verdict { name: "seat struck", why: "this notary's seat is struck from the request: an earlier attempt's release did not land from it" },
    Verdict {
        name: "submitter not allowed",
        why: "the request does not let this submitter commit it (self mode: its requester only; a pool request listing provers: those keys only)",
    },
    Verdict {
        name: "submitter's window not open",
        why: "the request lists this submitter after its first prover, whose window has not passed at the notary's finalized slot",
    },
    Verdict { name: "not the request's seat", why: "this notary's seat account does not hold its Jorts key and owner or does not name its link key" },
    Verdict { name: "seat fee too low", why: "the request's seat fee is below the least this notary works for, its template's size counted" },
    Verdict {
        name: "template too long",
        why: "the request's template is longer than the request this session carries (max_request_len), which the notary's limit bounds",
    },
    Verdict {
        name: "limits not the request's",
        why: "the session's count of requests or response limits are not the request's (N_REQUESTS, MAX_RESPONSE_RECORDS, MAX_RESPONSE_BYTES), or its relay ceiling is not the one they need",
    },
    Verdict {
        name: "submitter not proven",
        why: "the admission block is not a request address, a submitter and that submitter's Solana signature on the session id",
    },
    Verdict {
        name: "context not the request's",
        why: "the session's context is not the hash of the notary's program and cluster, the request, the submitter and the notary's seat",
    },
    Verdict {
        name: "prover not the request's submitter",
        why: "the notary serves this prover's key only for sessions submitted by the Solana key its operator listed with it",
    },
    Verdict {
        name: REQUEST_BUSY,
        why: REQUEST_BUSY_WHY,
    },
    Verdict {
        name: REQUEST_ENDORSED,
        why: "the notary endorsed another session of this request and waits for its commitment: it serves the request again from the slot the refusal names (that endorsement's commit-by slot), or at once if the request reopens; the request's other seats are not held by it, and its requester's own key is always served",
    },
];

/// The verdict of a session refused because this seat already runs [`MAX_SESSIONS_PER_REQUEST`]
/// concurrent non-requester sessions for its request ([`Sessions`]).
pub const REQUEST_BUSY: &str = "request busy";

/// The reason a prover reports for [`REQUEST_BUSY`]: transient contention on the request, not a
/// permanent failure of the request.
pub const REQUEST_BUSY_WHY: &str = "the notary runs as many sessions for this request at once as it serves; the requester's own key is always served";

/// The verdict of a session refused because this seat's endorsement of another session of its
/// request is outstanding ([`Sessions`]): sent with the slot to come back at.
pub const REQUEST_ENDORSED: &str = "request endorsed";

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
/// [`SUBMITTER_DOMAIN`] and the session id, which hashes the context (the request, the submitter
/// and the seat among it), both parties' keys and both nonces.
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

/// Sessions a seat runs at once for one request up to their endorsement, its requester's own not
/// counted. A request pays its seat one fee, for the one session whose commitment wins; every
/// other session for it is unpaid work and, once endorsed, a spent leaf. Two lets a second prover
/// run while one stalls or races, and bounds what provers who never commit cost the seat per
/// request to two sessions of work at a time. A session's slot frees when it endorses: what
/// follows is a wait on the chain for its commitment, which costs the seat no work and must not
/// keep other provers out while a prover that never commits lets the commit-by slot pass. The
/// requester's own key is outside the bound ([`ChainSeat`]): provers that fill the slots and stall
/// cannot keep the requester from answering its own request. Every key, the requester's included,
/// is charged to the daemon's per-key failure budget ([`pqtlsn_mpc::remote::ProverBudget`]).
pub const MAX_SESSIONS_PER_REQUEST: usize = 2;

/// Hello puzzle bits the second session for one request pays beyond the seat's own
/// ([`pqtlsn_mpc::release::SeatHold::extra_puzzle_bits`]), while another non-requester session for
/// it runs: three, eight times the seat's puzzle. Its source is the puzzle's measured cost and the
/// seat's hello: `solve_puzzle` measured on hbox (i9-12900, one P-core, load 5.9, 2026-12-12) takes
/// 220 ns a SHA3-256, 0.065 s for the stock 18 bits and 0.40 s for 21; `docs/RUNNING_A_SEAT.md` puts
/// 18 bits at 0.25 s on a slower prover, which makes 21 bits 2 s there. The solving time is
/// exponential: its 99th percentile, 4.6 times the mean, is 9.2 s on that slower prover, inside the
/// seat's whole 20 s hello (`pqtlsn_mpc::daemon::Deadlines::hello`) beside the admission's chain
/// reads. A fourth bit would put it at 18 s there, past what the hello leaves. A prover refuses more
/// than `pqtlsn_mpc::remote::MAX_PUZZLE_BITS` (24) in all, where the increment stops.
pub const CONCURRENT_PUZZLE_BITS: u8 = 3;

/// What a seat process holds per request, outside its requester's own sessions (in memory: one per
/// seat process, shared by every clone of its [`ChainSeat`]): the sessions it runs up to their
/// endorsement ([`MAX_SESSIONS_PER_REQUEST`]), and its one outstanding endorsement.
///
/// **One outstanding endorsement per request per seat.** A request pays its seat one fee, and every
/// endorsement spends one of the seat's 65,536 Jorts leaves. Once this seat has endorsed a session
/// for request R (instance i, attempt n, commit-by slot c), it admits no other non-requester
/// session for R, at the hello or a bind, until that endorsement is resolved, and it endorses no
/// other: its MPC work is bounded with its leaves. Each case of the lifecycle:
///
/// * **Resolved by a commitment**: R reads as committed, and the usual rule refuses every session
///   (`request not open`); once released, the request concludes.
/// * **Resolved by the clock**: from a finalized slot at or past c nothing can commit the
///   endorsement, and the next session for R is admitted as before.
/// * **Resolved by a reopen or a new instance**: the request read at the hello is attempt n + 1 (a
///   reopen) or another instance (closed and made again): the record is stale, and the session is
///   admitted.
/// * **The requester** is exempt as today: its own key is admitted and endorsed whatever is
///   outstanding (provers cannot keep it from answering its own request). Its endorsement is
///   recorded like any other, so it holds out provers in its turn.
/// * **Two provers racing before any endorsement**: both may be admitted, up to
///   [`MAX_SESSIONS_PER_REQUEST`] (the second paying [`CONCURRENT_PUZZLE_BITS`] more at its hello).
///   Only the first to reach the endorsement step is endorsed: the check and the record are one
///   step under this lock, before the journal and before the key signs. The other's endorsement
///   step ends its session with [`REQUEST_ENDORSED`] and the slot c in place of an endorsement (a
///   tagged frame the prover reads, `pqtlsn_mpc::quorum`), with no leaf spent, and it is not
///   counted against its key's failure budget.
/// * **A prover that endorses and stalls**: every other prover is refused at its hello with
///   [`REQUEST_ENDORSED`] and the slot c, at this seat only, for at most one commit window
///   ([`commit_window`] of its response: 399 slots, about 86 s on mainnet-beta, for one small
///   record; [`request::MAX_COMMIT_WINDOW_SLOTS`] for the largest buffer). The request's other
///   listed seats are not held. A key that endorses and stalls again must win the next race at c
///   with a whole session; each time it costs that key a session and its failure budget a failure.
/// * **A restart**: the record is each endorsement's journal line ([`Journal`], written before the
///   key signs, read back at start and kept until nothing can release it): a seat process reads its
///   journal into this book before its first admission, so the bound survives a restart wherever
///   the seat's releases do. A seat without a journal (tests) loses it with its sessions.
/// * **Prepared (warm) sessions** are admitted for a request at their bind, by the same
///   [`ChainSeat::admit`]: the same refusal, the same harder puzzle (on top of what their hello
///   paid), the same endorsement step.
/// * **Batches and sealed requests** are one request account each: one endorsement for the whole
///   batch, and a sealed answer's endorsement is recorded as any other.
///
/// Over a request's life L slots (from its first endorsement to its deadline), with no commitment,
/// a seat therefore spends at most `1 + L / W` leaves on it, W the commit window of its smallest
/// response ([`max_endorsements`]), and runs at most [`MAX_SESSIONS_PER_REQUEST`] sessions per
/// endorsement.
#[derive(Clone, Debug, Default)]
pub struct Sessions(Arc<Mutex<Book>>);

/// What [`Sessions`] keeps.
#[derive(Debug, Default)]
struct Book {
    /// Non-requester sessions running per request, up to their endorsement.
    running: HashMap<[u8; 32], usize>,
    /// The latest endorsement per request.
    endorsed: HashMap<[u8; 32], Outstanding>,
    /// Whether the journal's endorsements were read in ([`Sessions::seed`]).
    seeded: bool,
}

/// One endorsement's place in the book: the request's instance and attempt it named, its
/// commit-by slot and its release lock (which names it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Outstanding {
    at: (u64, u32),
    commit_by: u64,
    lock: [u8; 32],
}

impl Book {
    /// The commit-by slot of an endorsement for `request` at `at` that a finalized slot `finalized`
    /// has not passed (`None` for `finalized` unknown: any endorsement at `at`).
    fn outstanding(&self, request: &[u8; 32], at: (u64, u32), finalized: Option<u64>) -> Option<u64> {
        self.endorsed.get(request).filter(|o| o.at == at && finalized.is_none_or(|f| f < o.commit_by)).map(|o| o.commit_by)
    }

    /// Keep `o` as `request`'s endorsement, unless one of the same instance and attempt reaches
    /// later (a requester's endorsement beside a prover's).
    fn note(&mut self, request: [u8; 32], o: Outstanding) {
        match self.endorsed.get(&request) {
            Some(prev) if prev.at == o.at && prev.commit_by > o.commit_by => {}
            Some(prev) if prev.at > o.at => {}
            _ => {
                self.endorsed.insert(request, o);
            }
        }
    }

    /// Evict endorsements whose `commit_by` slot has passed at `finalized`, so long-lived seats do
    /// not accumulate stale entries across resolved requests.
    fn prune(&mut self, finalized: u64) {
        self.endorsed.retain(|_, o| finalized < o.commit_by);
    }
}

impl Sessions {
    /// Read the endorsements of `journal` into the book, once per seat process: what a restart
    /// keeps of the outstanding endorsements.
    fn seed(&self, journal: Option<&dyn Journal>) {
        let Ok(mut b) = self.0.lock() else { return };
        if std::mem::replace(&mut b.seeded, true) {
            return;
        }
        for j in journal.map(Journal::entries).unwrap_or_default() {
            let e = j.endorsement;
            b.note(e.request, Outstanding { at: (e.instance, e.attempt), commit_by: e.commit_by, lock: e.lock });
        }
    }

    /// A slot for one more session for `request`, if fewer than [`MAX_SESSIONS_PER_REQUEST`] run,
    /// with how many ran before it.
    fn take(&self, request: [u8; 32]) -> Option<(Slot, usize)> {
        let mut b = self.0.lock().ok()?;
        let n = b.running.entry(request).or_default();
        if *n >= MAX_SESSIONS_PER_REQUEST {
            return None;
        }
        *n += 1;
        Some((Slot { sessions: self.clone(), request }, *n - 1))
    }

    /// Sessions running for `request` that count against the bound.
    #[must_use]
    pub fn running(&self, request: &[u8; 32]) -> usize {
        self.0.lock().map_or(0, |b| b.running.get(request).copied().unwrap_or(0))
    }

    /// The commit-by slot of this seat's endorsement for `request` at its instance and attempt
    /// `at`, if it has one that a finalized slot `finalized` has not passed (`None`: unknown).
    /// When `finalized` is known, stale entries whose `commit_by <= finalized` are pruned.
    #[must_use]
    pub fn endorsed(&self, request: &[u8; 32], at: (u64, u32), finalized: Option<u64>) -> Option<u64> {
        let mut b = self.0.lock().ok()?;
        if let Some(f) = finalized {
            b.prune(f);
        }
        b.outstanding(request, at, finalized)
    }

    /// Evict endorsements whose `commit_by` slot has passed at `finalized`.
    fn prune(&self, finalized: u64) {
        if let Ok(mut b) = self.0.lock() {
            b.prune(finalized);
        }
    }

    /// Record the endorsement about to be signed for `request` (`o`, at finalized slot `finalized`),
    /// or the commit-by slot of the outstanding one that refuses it; `exempt` (the requester's own
    /// session) is never refused. Returns what the book held before, for [`Sessions::unreserve`].
    fn reserve(&self, request: [u8; 32], o: Outstanding, finalized: u64, exempt: bool) -> std::result::Result<Option<Outstanding>, u64> {
        let mut b = self.0.lock().map_err(|_| o.commit_by)?;
        b.prune(finalized);
        if let Some(until) = b.outstanding(&request, o.at, Some(finalized)).filter(|_| !exempt) {
            return Err(until);
        }
        let prev = b.endorsed.get(&request).copied();
        b.note(request, o);
        Ok(prev)
    }

    /// Undo [`Sessions::reserve`] of the endorsement with lock `lock`, whose signature never came to
    /// exist: the book holds `prev` again, unless another endorsement took the place since.
    fn unreserve(&self, request: [u8; 32], lock: &[u8; 32], prev: Option<Outstanding>) {
        if let Ok(mut b) = self.0.lock() {
            if b.endorsed.get(&request).is_some_and(|o| o.lock == *lock) {
                match prev {
                    Some(p) => b.endorsed.insert(request, p),
                    None => b.endorsed.remove(&request),
                };
            }
        }
    }
}

/// The most endorsements a seat makes for one attempt of one request whose first endorsement is at
/// finalized slot `first` and whose deadline is `deadline`, when no commitment lands and every
/// commit window is `window` slots ([`commit_window`] of the response, [`Sessions`]): each
/// endorsement's commit-by slot is `min(f + window, deadline)` for the finalized slot f it is signed
/// at, the next comes only at a finalized slot at or past it, and none is signed once that slot
/// would leave no slot past the finalized lag to land in ([`commit_by`]).
#[must_use]
pub fn max_endorsements(first: u64, deadline: u64, window: u64) -> u64 {
    let (mut f, mut n) = (first, 0);
    loop {
        let by = f.saturating_add(window).min(deadline);
        if !lands_before(f, 0, by) {
            return n;
        }
        n += 1;
        f = by;
    }
}

/// One session's place in [`Sessions`]: freed when its hold endorses or drops.
struct Slot {
    sessions: Sessions,
    request: [u8; 32],
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut b) = self.sessions.0.lock() {
            if let Some(n) = b.running.get_mut(&self.request) {
                *n -= 1;
                if *n == 0 {
                    b.running.remove(&self.request);
                }
            }
        }
    }
}

/// A seat's rule for chain-ordered release ([`DeferredSeat`]): it admits a session for an open
/// request that lists this seat, for a submitter the request allows and proved, under the context
/// of that request, submitter and seat; it endorses the session's statement with its Jorts key and
/// a release lock, waits for the commitment of exactly that endorsement and releases with the
/// lock's token.
#[derive(Clone)]
pub struct ChainSeat {
    /// What runs this seat: the deployments sol-pqtlsn's table lets it serve
    /// ([`policy::seat_serves`]).
    pub kind: SeatKind,
    pub view: Arc<dyn ChainView>,
    pub poll: Duration,
    pub releaser: Arc<dyn Releaser>,
    /// Where each endorsed session's token and masked secret are kept before the signature
    /// exists ([`Journal`]: a file, or a browser page's storage), for [`pending_releases`] after a
    /// restart. `None` only where nothing outlives the process (tests), whose restart loses its
    /// sessions.
    pub journal: Option<Arc<dyn Journal>>,
    /// This seat's account ([`pqtlsn_sol_wire::account::seat`]): what a request lists and the
    /// session's context hashes.
    pub address: [u8; 32],
    /// The Solana key that owns this seat's account.
    pub owner: [u8; 32],
    /// The least [`request::SEAT_FEE`] this seat works for ([`check_seat_fee`]): its session
    /// floor, the greater one under the response check, and a floor per started KiB of a pool
    /// request's template ([`Floors::NONE`] serves any).
    pub fees: Floors,
    /// The key that endorses, which the seat account pins ([`crate::release_key`]).
    pub release_key: Arc<dyn ReleaseKey>,
    /// If set, serve a chain-ordered session only to a prover listed here, and only when the
    /// session's submitter is the Solana key listed with it: pairs of the SHA3-256 digest of a
    /// prover's ML-DSA-87 key (which the hello proves) and the Solana key it commits with (which
    /// the admission names and proves). Prepared sessions are then held for listed keys only.
    pub prover_accounts: Option<Vec<([u8; 32], [u8; 32])>>,
    /// The sessions this seat process runs per request ([`MAX_SESSIONS_PER_REQUEST`]) and its one
    /// outstanding endorsement per request ([`Sessions`]).
    pub sessions: Sessions,
}

impl std::fmt::Debug for ChainSeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainSeat")
            .field("cluster", &self.view.cluster())
            .field("poll", &self.poll)
            .field("journal", &self.journal.is_some())
            .finish()
    }
}

impl ChainSeat {
    /// The hold of a session for request `request` by `submitter`, as if admitted now (for the
    /// request's instance and attempt the view shows): for tests that start a session past its
    /// links.
    #[cfg(test)]
    pub(crate) fn hold_for(&self, request: [u8; 32], submitter: [u8; 32], link_key: Vec<u8>) -> ChainHold {
        let reg = self.view.account(&request).ok().flatten().as_deref().and_then(Registration::read).expect("the test's request account");
        ChainHold::new(self.clone(), request, reg, submitter, link_key, None, 0)
    }
}

impl DeferredSeat for ChainSeat {
    fn admit(&self, a: &Admission<'_>) -> std::result::Result<(Box<dyn SeatHold>, Option<[u8; 32]>), Refusal> {
        // What a restart kept of this seat's outstanding endorsements, read in before the first.
        self.sessions.seed(self.journal.as_deref());
        let block = pqtlsn_sol_wire::context::Admission::from_bytes(a.proof).ok_or(verdict("submitter not proven"))?;
        let reg = check_registered(&*self.view, &block.request, &self.address, &block.submitter).map_err(|e| match e {
            NotServable::NotListed { .. } => verdict("seat not listed"),
            NotServable::Struck { .. } => verdict("seat struck"),
            NotServable::NotAllowed { .. } => verdict("submitter not allowed"),
            NotServable::NotYet { .. } => verdict("submitter's window not open"),
            _ => verdict("request not open"),
        })?;
        if !submitter_proven(&block.submitter, a.sid, &block.submitter_sig) {
            return Err(verdict("submitter not proven").into());
        }
        // The context the session signs is this seat's program and cluster, the request it read,
        // the submitter and this seat: what `Commit` requires of the statement.
        if session_context(&self.view.cluster(), &block.request, &block.submitter, &self.address) != a.cfg.context {
            return Err(verdict("context not the request's").into());
        }
        if let Some(accounts) = &self.prover_accounts {
            if !accounts.iter().any(|(k, sol)| k == a.prover_key && *sol == block.submitter) {
                return Err(verdict("prover not the request's submitter").into());
            }
        }
        // The requester's policy and this session, by the table every component shares
        // (`policy::serve`, which the program applies to the statement at `Commit`), and the
        // deployments this seat's kind serves: the verdict is the name of the rule that refuses.
        // An asymmetric session for a request that allows only the authenticated engine stops
        // here (`EngineNotAllowed`): no leaf, no slot, nothing charged to the submitter's key.
        reg.verdict(a.cfg).map_err(|(name, why)| Refusal::from(Verdict { name, why }))?;
        policy::seat_serves(&a.cfg.axes(), self.kind).map_err(|r| Refusal::from(Verdict { name: r.name(), why: r.why() }))?;
        // A pool request's template is one record of at most the session's `max_request_len`,
        // which the hello already held to this notary's limit: a longer one is refused here, not
        // after the preprocessing (its encoding is the text and 8 bytes).
        let n = usize::from(reg.n_requests.max(1));
        if usize::from(reg.template_len).saturating_sub(TEMPLATE_OVERHEAD * n) > a.cfg.max_request_len * n {
            return Err(verdict("template too long").into());
        }
        // A session bound at its hello runs the request's count and limits from the start; a
        // prepared one adopts them at its binding, where `SeatHold::request` holds it to them.
        if a.cfg.bind == pqtlsn_mpc::session::BindAt::Hello && !reg.runs(a.cfg) {
            return Err(verdict("limits not the request's").into());
        }
        // The seat fee the request pays is at least the least this seat works for, the template's
        // size priced (R6).
        check_seat_fee(&reg, &self.fees).map_err(|_| verdict("seat fee too low"))?;
        // This seat's account holds its key, owner and link key, checked before any work (F7).
        check_seat(&*self.view, &self.address, &*self.release_key, &self.owner, a.seat_key).map_err(|_| verdict("not the request's seat"))?;
        // The requester's own key is always served. Any other is refused while this seat's
        // endorsement of another session of this attempt is outstanding ([`Sessions`]): until its
        // commit-by slot, which the refusal names (a failed read of the slot refuses with it too).
        // Otherwise it takes one of the request's slots, and the second pays a harder puzzle.
        let (slot, extra_bits) = if block.submitter == reg.requester {
            (None, 0)
        } else {
            let at = (reg.instance, reg.attempt);
            if let Some(until) = self.sessions.endorsed(&block.request, at, None) {
                match self.view.slot() {
                    Ok(f) if f >= until => self.sessions.prune(f),
                    _ => return Err(Refusal { verdict: verdict(REQUEST_ENDORSED), until: Some(until) }),
                }
            }
            let (slot, before) = self.sessions.take(block.request).ok_or(verdict(REQUEST_BUSY))?;
            (Some(slot), if before > 0 { CONCURRENT_PUZZLE_BITS } else { 0 })
        };
        let hold = ChainHold::new(self.clone(), block.request, reg, block.submitter, a.seat_key.to_vec(), slot, extra_bits);
        Ok((Box::new(hold), Some(block.submitter)))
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

/// Bytes a template's encoding adds to its one record's text (`u32` length, text, `u32` count of
/// private ranges: none in a pool request).
const TEMPLATE_OVERHEAD: usize = 8;

/// The request account as read at a session's admission names the template it was made for (and
/// a pool request carries its bytes), and its policy takes the session: a session over any other
/// request stops before a record is made. Every field read here is fixed when the request is
/// created (template, policy, count, limits), so the admission's read decides it and the request
/// stage reads nothing from the chain: it runs after the TLS handshake, while the server waits for
/// the request (api.kraken.com closes after 15 s), and a finalized read behind a public RPC's 429
/// backoff took 10 s there (devnet run 11). An account closed and created again at the address
/// since the admission is another instance, which the endorsement refuses
/// ([`SeatHold::endorse`]) and `Commit` would.
fn session_fits(reg: &Registration, cfg: &pqtlsn_mpc::session::Config, template: &[u8; 32], count: usize) -> Result<()> {
    if reg.template != *template {
        return Err(MpcError::Refused("the request is not the template the request account names"));
    }
    // The requester chose how its request may be sent; nothing else is run for it.
    if let Some(why) = reg.refusal(cfg) {
        return Err(MpcError::Refused(why));
    }
    // The list the template digest names has the account's count, and the session runs it with
    // the account's limits: the seat endorses no other count of request records.
    if count != usize::from(reg.n_requests) || !reg.runs(cfg) {
        return Err(MpcError::Refused(verdict("limits not the request's").why));
    }
    Ok(())
}

const NOT_A_REQUEST: &str = "the session's request is not a request account of the program";

/// One admitted chain-ordered session at a [`ChainSeat`].
pub(crate) struct ChainHold {
    seat: ChainSeat,
    request: [u8; 32],
    /// The instance and attempt of the request the session was admitted for: the endorsement is
    /// for these or for nothing.
    at: (u64, u32),
    /// The key that will commit, as the admission named and proved it.
    submitter: [u8; 32],
    /// The request account as the admission read it: what the request stage holds the session
    /// to ([`session_fits`]), with no read of its own.
    admitted: Registration,
    /// This seat's ML-DSA-87 link key, which this seat's account must name.
    link_key: Vec<u8>,
    /// The release token, drawn when the seat endorses and revealed only in its release.
    token: Option<zeroize::Zeroizing<[u8; pqtlsn_sol_wire::release::TOKEN_LEN]>>,
    /// What the seat endorsed, and the bytes it handed the prover.
    endorsed: Option<(Endorsement, Vec<u8>)>,
    /// The request account as read when the session was bound to it ([`SeatHold::request`]):
    /// the count and limits its response is judged by.
    bound: Option<Registration>,
    /// The request account as read once it held this session's commitment.
    committed: Option<Registration>,
    released: bool,
    /// This session's place in the request's bound until it endorses; none for the requester's
    /// own.
    slot: Option<Slot>,
    /// The hello puzzle bits it pays beyond the seat's own: [`CONCURRENT_PUZZLE_BITS`] for the
    /// second non-requester session of a request, else none.
    extra_bits: u8,
    /// This process's claim on posting the release of the token's lock, from the endorsement until
    /// the hold drops ([`ReleaseClaim`]): [`recover`] leaves the session to the hold meanwhile.
    claim: Option<ReleaseClaim>,
    /// How long a run of failed chain reads lasts before the hold ends ([`hold_wait`]): the wall
    /// clock's only part in the hold's life ([`wait_committed`]).
    backstop: Duration,
}

impl ChainHold {
    fn new(
        seat: ChainSeat,
        request: [u8; 32],
        admitted: Registration,
        submitter: [u8; 32],
        link_key: Vec<u8>,
        slot: Option<Slot>,
        extra_bits: u8,
    ) -> Self {
        Self {
            seat,
            request,
            at: (admitted.instance, admitted.attempt),
            submitter,
            admitted,
            link_key,
            token: None,
            endorsed: None,
            bound: None,
            committed: None,
            released: false,
            slot,
            extra_bits,
            claim: None,
            backstop: hold_wait(),
        }
    }
}

impl SeatHold for ChainHold {
    fn request(&mut self, cfg: &pqtlsn_mpc::session::Config, template: &[u8; 32], count: usize) -> Result<()> {
        session_fits(&self.admitted, cfg, template, count)?;
        self.bound = Some(self.admitted);
        Ok(())
    }

    /// Records the request's `Commit` takes, against the limits of the request as the session
    /// was bound to it.
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        self.bound.is_some_and(|r| r.sealable(records))
    }

    /// Endorse the statement this seat accepted, for the records it holds: the request read again
    /// at finalized is still open to this session (the instance and attempt it was admitted for,
    /// before its deadline, listing this seat unstruck, allowing the submitter), the statement
    /// signs this session's context, this seat's account
    /// still holds its key, and that key outlives the release window of the commit-by slot,
    /// `min(finalized slot + commit_window(the records' size), deadline)`. Then a fresh token,
    /// journaled with the masked secret and everything the endorsement names before the key signs
    /// ([`Journal`]), and the key's signature ([`Endorsement::in_buffer`]). The same
    /// statement again gets the same bytes; another is refused. Before the journal and the
    /// signature, the endorsement takes the request's one outstanding place at this seat
    /// ([`Sessions`]): if another session's endorsement of this attempt holds it (and its commit-by
    /// slot has not passed at the finalized slot read here), this one is refused with
    /// [`REQUEST_ENDORSED`] and that slot ([`MpcError::RefusedUntil`]), and no leaf is spent; the
    /// requester's own session is never refused so. The session's slot in the request's bound
    /// frees here.
    fn endorse(&mut self, message: &[u8], records: &[Vec<u8>], masked: &[u8]) -> Result<Vec<u8>> {
        use pqtlsn_sol_wire::release::{lock, MASKED_LEN, TOKEN_LEN};
        let digest = statement_digest(message)?;
        if let Some((e, bytes)) = &self.endorsed {
            return if e.statement_digest == digest {
                Ok(bytes.clone())
            } else {
                Err(MpcError::Protocol("a seat endorses one statement per session"))
            };
        }
        if WAITING.load(Ordering::SeqCst) >= MAX_WAITS {
            return Err(MpcError::Refused("this seat waits on as many commitments as it may: try again once some land or lapse"));
        }
        let masked: [u8; MASKED_LEN] = masked.try_into().map_err(|_| MpcError::Refused("the program opens SHA-256 suites only"))?;
        let resp_commit =
            pqtlsn_mpc::quorum::deferred_response_commitment(records).ok_or(MpcError::Refused("a response the program would not commit"))?;
        let s = &self.seat;
        let cluster = s.view.cluster();
        let reg = check_registered(&*s.view, &self.request, &s.address, &self.submitter).map_err(|e| MpcError::Refused(e.refusal()))?;
        if (reg.instance, reg.attempt) != self.at {
            return Err(MpcError::Refused("the request was reopened, or made again, since this session was admitted"));
        }
        check_seat(&*s.view, &s.address, &*s.release_key, &s.owner, &self.link_key)?;
        let finalized = s.view.slot()?;
        let commit_by = commit_by(finalized, reg.deadline_slot, records.iter().map(Vec::len).sum())?;
        if seat_expiry(&*s.view, &s.address)? < request::release_end(commit_by) {
            return Err(MpcError::Refused("this seat's key expires before the release window of a commitment now ends: rotate it"));
        }
        let token = self.token.get_or_insert_with(|| {
            let mut t = zeroize::Zeroizing::new([0u8; TOKEN_LEN]);
            pqtlsn_crypto::rng::Prg::from_os().fill(&mut t[..]);
            t
        });
        let lock = lock(&pqtlsn_crypto::keccak::Keccak256, token);
        // Claimed before it is journaled: a recovery pass never posts what this hold may post.
        if self.claim.is_none() {
            self.claim = Some(ReleaseClaim::take(&lock).ok_or(MpcError::Protocol("this process already holds the release lock"))?);
        }
        let e = Endorsement {
            program_id: cluster.program_id,
            request: self.request,
            instance: reg.instance,
            attempt: reg.attempt,
            seat: s.address,
            statement_digest: digest,
            resp_commit,
            lock,
            commit_by,
        };
        let st = crate::release_key::endorsed_statement(message, &e)?;
        if st.core().context != session_context(&cluster, &self.request, &self.submitter, &s.address) {
            return Err(MpcError::Refused("the statement's context is not this session's"));
        }
        let pqtlsn_wire::statement::Statement::Shared(shared) = &st else {
            return Err(MpcError::Refused("an endorsement is for a deferred statement only"));
        };
        // The request's one outstanding endorsement at this seat, taken before anything is
        // journaled or signed: the loser of a race ends here with the slot to come back at.
        s.sessions.seed(s.journal.as_deref());
        let place = Outstanding { at: (reg.instance, reg.attempt), commit_by, lock };
        let prev = s
            .sessions
            .reserve(self.request, place, finalized, self.submitter == self.admitted.requester)
            .map_err(|until| MpcError::RefusedUntil { verdict: verdict(REQUEST_ENDORSED), until })?;
        // The token and the masked secret are on disk before any signature over the lock exists:
        // a restart after the prover's commitment still releases it.
        let signed = s
            .journal
            .as_ref()
            .map_or(Ok(()), |j| j.record(&Journaled { endorsement: e, engine: shared.engine, token: **token, masked }))
            .and_then(|()| s.release_key.endorse(message, &self.submitter, &e))
            .and_then(|sig| {
                if sig.len() == pqtlsn_sol_wire::jorts::sig_len(s.release_key.height()) {
                    Ok(sig)
                } else {
                    Err(MpcError::Malformed("endorsement signature"))
                }
            });
        // No signature: the place is given back (a journaled line still holds it after a restart
        // until its commit-by slot, the cautious side).
        let sig = signed.inspect_err(|_| s.sessions.unreserve(self.request, &lock, prev))?;
        let bytes = e.in_buffer(&sig).ok_or(MpcError::Malformed("endorsement signature"))?.to_vec();
        self.endorsed = Some((e, bytes.clone()));
        // From here the session costs the seat a wait on the chain, not work.
        self.slot = None;
        Ok(bytes)
    }

    /// Wait (finalized) until the request is committed with this session's endorsement, or until
    /// nothing can commit it any more ([`wait_committed`]). A commitment of any other session of
    /// this instance is [`OTHER_COMMITMENT`], not a failure of this one.
    fn committed(&mut self, message: &[u8]) -> Result<()> {
        let (e, _) = self.endorsed.as_ref().ok_or(MpcError::Protocol("the commitment before the endorsement"))?;
        if statement_digest(message)? != e.statement_digest {
            return Err(MpcError::Protocol("the seat waits only for the statement it endorsed"));
        }
        self.committed = Some(wait_committed_within(&*self.seat.view, e, self.seat.poll, self.backstop)?);
        Ok(())
    }

    /// Post this seat's release for the commitment it read: its `SATS_0 xor pad` and the token
    /// of its lock, until the release window of its commit-by slot ends. This seat's account must
    /// still hold its key and owner ([`check_seat`]); the release is posted again until the account
    /// shows it ([`post_until_seen`]).
    fn release(&mut self, message: &[u8], masked: &[u8]) -> Result<()> {
        use pqtlsn_sol_wire::release::MASKED_LEN;
        if std::mem::replace(&mut self.released, true) {
            return Err(MpcError::Protocol("a seat releases once per session"));
        }
        let reg = self.committed.ok_or(MpcError::Protocol("release before the commitment"))?;
        if self.endorsed.as_ref().map(|(e, _)| e.statement_digest) != Some(statement_digest(message)?) {
            return Err(MpcError::Protocol("a release for another statement than the one endorsed"));
        }
        let token = self.token.as_ref().ok_or(MpcError::Protocol("release before the endorsement"))?;
        let s = &self.seat;
        // A failed read of the seat account, or one showing none (a closed seat's account is gone),
        // teaches nothing: it is read again, as the posting is.
        let mut unread: Option<Instant> = None;
        let data = loop {
            let read = s.view.account(&s.address);
            if let Ok(Some(d)) = read {
                break d;
            }
            if unread.get_or_insert_with(Instant::now).elapsed() >= self.backstop {
                return Err(read.err().unwrap_or(MpcError::Refused("the seat is not an account of the program")));
            }
            sleep(s.poll);
        };
        check_seat_account(Some(&data), &*s.release_key, &s.owner, &self.link_key)?;
        let masked: [u8; MASKED_LEN] = masked.try_into().map_err(|_| MpcError::Refused("the program opens SHA-256 suites only"))?;
        // Nothing is posted outside the window: a release that cannot land reveals nothing.
        let req = self.request;
        post_until_seen_with(
            &*s.view,
            &|| s.releaser.release(&req, &masked, token),
            &req,
            (reg.instance, reg.attempt),
            request::release_end(reg.commit_by),
            s.poll,
            REPOST_AFTER,
            self.backstop,
        )
    }

    /// How long the link waits on the release phase at this seat: the commit window and the
    /// release window at [`SLOT_TIME`] a slot ([`hold_wait`]). It bounds the link's receives only;
    /// the hold itself ends by the chain ([`wait_committed`], [`post_until_seen`]).
    fn wait(&self) -> Duration {
        hold_wait()
    }

    fn extra_puzzle_bits(&self) -> u8 {
        self.extra_bits
    }
}

/// The prover's side of chain-ordered release ([`DeferredProver`]): as the submitter (Solana seed
/// `submitter`) of request account `request`, served by the listed seat `seat`, it proves its key
/// at the hello, names the request, checks the seat's endorsement and commits through
/// `committer`. Its session's context is [`ChainProver::context`].
#[derive(Clone)]
pub struct ChainProver {
    pub view: Arc<dyn ChainView>,
    pub committer: Arc<dyn Committer>,
    /// The secret seed of the Solana key that commits (a Solana keypair file's first 32 bytes).
    pub submitter: [u8; 32],
    /// The request account the session is for.
    pub request: [u8; 32],
    /// The seat account the session runs with: one of the request's seats.
    pub seat: [u8; 32],
    /// The request account as the last admission read it (`None`: no request account there), with
    /// the address it read: the request stage holds the session to it ([`session_fits`]) without a
    /// read of its own.
    admitted: Arc<Mutex<Option<([u8; 32], Option<Registration>)>>>,
    /// The finalized slot from which the seat serves the request again, if it refused this prover's
    /// last session with [`REQUEST_ENDORSED`] (its endorsement of another session outstanding).
    come_back: Arc<Mutex<Option<u64>>>,
}

impl ChainProver {
    /// The prover of request `request` at seat `seat`, committing as the Solana key of seed
    /// `submitter` through `committer`.
    #[must_use]
    pub fn new(view: Arc<dyn ChainView>, committer: Arc<dyn Committer>, submitter: [u8; 32], request: [u8; 32], seat: [u8; 32]) -> Self {
        Self { view, committer, submitter, request, seat, admitted: Arc::default(), come_back: Arc::default() }
    }

    /// The finalized slot from which the seat serves the request again, if it refused a session of
    /// this prover (or of a clone of it) because its endorsement of another session is outstanding
    /// ([`REQUEST_ENDORSED`]): when a prover's back-off comes back, instead of a guess.
    #[must_use]
    pub fn come_back(&self) -> Option<u64> {
        self.come_back.lock().ok().and_then(|c| *c)
    }

    /// The context of this prover's session ([`session_context`] of its view's program and
    /// cluster, its request, its submitter key and its seat): what its `Config::context` must be.
    #[must_use]
    pub fn context(&self) -> [u8; 32] {
        session_context(&self.view.cluster(), &self.request, &solana_address(&self.submitter), &self.seat)
    }
}

impl DeferredProver for ChainProver {
    fn admission(&self, cfg: &pqtlsn_mpc::session::Config, sid: &[u8; 32]) -> Result<Vec<u8>> {
        if cfg.context != self.context() {
            return Err(MpcError::Refused("the session's context is not this prover's request's"));
        }
        // Read here, before the handshake: the request stage only compares (`session_fits`). An
        // account that is not there is the seat's to refuse at the hello, in its words.
        let reg = self.view.account(&self.request)?.as_deref().and_then(Registration::read);
        *self.admitted.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((self.request, reg));
        let block = pqtlsn_sol_wire::context::Admission {
            request: self.request,
            submitter: solana_address(&self.submitter),
            submitter_sig: submitter_proof(&self.submitter, sid),
        };
        Ok(block.to_bytes().to_vec())
    }

    fn request(&self, cfg: &pqtlsn_mpc::session::Config, template: &[u8; 32], count: usize) -> Result<()> {
        let admitted = *self.admitted.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match admitted {
            Some((at, Some(reg))) if at == self.request => session_fits(&reg, cfg, template, count),
            Some((at, None)) if at == self.request => Err(MpcError::Refused(NOT_A_REQUEST)),
            _ => Err(MpcError::Protocol("the request stage before this prover's admission")),
        }
    }

    /// Records the request's `Commit` takes, against the limits the request account holds.
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        self.view.account(&self.request).ok().flatten().as_deref().and_then(Registration::read).is_some_and(|r| r.sealable(records))
    }

    /// The seat's endorsement is checked here as `Commit` will judge it, before anything is sent
    /// ([`check_endorsement`]): over this instance of the request, the statement, `R` of these
    /// records and the lock and commit-by slot beside the signature, under the seat's current key
    /// on a leaf no commitment took, the key outliving the release window; and the commit-by slot
    /// is still ahead of the cluster. A `Commit` that would fail on any of it never publishes the
    /// pad.
    fn commit(&self, message: &[u8], endorsement: &[u8], records: &[Vec<u8>], pad: &[u8], salt: Option<&[u8; 32]>) -> Result<()> {
        use pqtlsn_wire::statement::Kind;
        use pqtlsn_wire::Keccak;
        // A deferred statement with its pad's salt (a public request), or a sealed one with none.
        let statement = pqtlsn_mpc::quorum::signed_part(message)
            .filter(|s| match pqtlsn_wire::statement::kind_of(s) {
                Some(Kind::SharedDeferred) => salt.is_some(),
                Some(Kind::SharedSealed) => salt.is_none(),
                _ => false,
            })
            .and_then(|s| <&[u8; STATEMENT_LEN]>::try_from(s).ok())
            .ok_or(MpcError::Malformed("a deferred or sealed statement"))?;
        let pad: [u8; 32] = pad.try_into().map_err(|_| MpcError::Refused("the program opens SHA-256 suites only"))?;
        let endorsement: &[u8; ENDORSEMENT_LEN] = endorsement.try_into().map_err(|_| MpcError::Malformed("the seat's endorsement"))?;
        let parts = pqtlsn_sol_wire::release::endorsement_parts(endorsement).ok_or(MpcError::Malformed("the seat's endorsement"))?;
        let resp_commit =
            pqtlsn_mpc::quorum::deferred_response_commitment(records).ok_or(MpcError::Malformed("a response the program would not commit"))?;
        let reg = self
            .view
            .account(&self.request)?
            .as_deref()
            .and_then(Registration::read)
            .ok_or(MpcError::Refused("the session's request is not a request account of the program"))?;
        // `Commit` refuses a statement under an engine the request does not allow (`ENGINE`).
        let engine = pqtlsn_mpc::quorum::SignedMessage::parse(message)?.engine;
        if reg.engines == request::ENGINES_AUTHENTICATED_ONLY && engine != pqtlsn_mpc::session::Engine::Authenticated {
            return Err(MpcError::Refused("the request allows only the authenticated engine"));
        }
        let statement_digest = pqtlsn_crypto::keccak::Keccak256.hash(statement);
        // The release commitment's opening, as the request's answer takes it (`POLICY`
        // otherwise): a public request's pad and salt; a sealed one's pad sealed to its recipient.
        let opening = match (salt, reg.answer) {
            (Some(salt), request::ANSWER_PUBLIC) => crate::commit::Opening::Posted { pad, salt: *salt },
            (None, request::ANSWER_SEALED) => crate::commit::Opening::Sealed {
                sealed_pad: seal_pad(&self.view.cluster().program_id, &self.request, reg.instance, &reg.recipient, &statement_digest, &pad)
                    .ok_or(MpcError::Refused("the request's recipient is no Ed25519 key a secret opens: its pad would be lost"))?,
            },
            _ => return Err(MpcError::Refused("the session's release order is not the one the request's answer takes")),
        };
        let e = Endorsement {
            program_id: self.view.cluster().program_id,
            request: self.request,
            instance: reg.instance,
            attempt: reg.attempt,
            seat: self.seat,
            statement_digest,
            resp_commit,
            lock: *parts.lock,
            commit_by: parts.commit_by,
        };
        check_endorsement(&*self.view, &e, &parts)?;
        if !lands_before(self.view.slot()?, 0, e.commit_by) {
            return Err(MpcError::Refused("the seat's commit-by slot has passed: no commitment of its endorsement can land"));
        }
        self.committer.commit(&Submission { request: self.request, seat: self.seat, statement, endorsement, endorsed: e, records, opening })
    }

    fn verdicts(&self) -> &'static [Verdict] {
        VERDICTS
    }

    fn refused_until(&self, verdict: &Verdict, until: u64) {
        if verdict.name == REQUEST_ENDORSED {
            if let Ok(mut c) = self.come_back.lock() {
                *c = Some(until);
            }
        }
    }
}

/// The seat's endorsement `e` with the signature field of `parts` (the buffer's endorsement) as
/// `Commit` will judge it: for the instance and attempt of the request the view shows
/// ([`request::CREATED_SLOT`], [`request::ATTEMPT`]), from a seat the request has not struck, its
/// commit-by slot at most the request's deadline, by the current Jorts key of the live seat account
/// at `e.seat`, at the height it records, which does not expire before the release window of that
/// slot ends, on a leaf no `Commit` took ([`pqtlsn_sol_wire::account::seat::LEAVES`]). Returns the
/// leaf.
pub fn check_endorsement(view: &dyn ChainView, e: &Endorsement, parts: &pqtlsn_sol_wire::release::InBuffer<'_>) -> Result<u32> {
    use pqtlsn_sol_wire::account::seat as st;
    let h = pqtlsn_crypto::keccak::Keccak256;
    let reg = view
        .account(&e.request)?
        .as_deref()
        .and_then(Registration::read)
        .ok_or(MpcError::Refused("the endorsement's request is not a request account of the program"))?;
    if reg.instance != e.instance {
        return Err(MpcError::Refused("the endorsement is for another instance of the request at its address"));
    }
    if reg.attempt != e.attempt {
        return Err(MpcError::Refused("the endorsement is for another attempt of the request: it was reopened"));
    }
    if reg.struck(&e.seat) {
        return Err(MpcError::Refused("the request struck the endorsing seat"));
    }
    if e.commit_by > reg.deadline_slot {
        return Err(MpcError::Refused("the endorsement's commit-by slot is past the request's deadline"));
    }
    let seat = seat_account_at(view, &e.seat)?;
    if u64::from_le_bytes(seat[st::EXPIRY..st::EXPIRY + 8].try_into().expect("8 bytes")) < request::release_end(e.commit_by) {
        return Err(MpcError::Refused("the seat's key expires before the release window of the endorsement's commit-by slot ends"));
    }
    let pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN] = seat[st::PK_SEED..st::PK_SEED + pqtlsn_sol_wire::jorts::PK_LEN].try_into().expect("40 bytes");
    let height = st::height_of(&seat).expect("a live seat");
    let leaf = parts
        .signature(height)
        .and_then(|sig| pqtlsn_sol_wire::jorts::verify(&h, &pk, height, &e.digest(&h), sig))
        .ok_or(MpcError::Refused("the seat's endorsement does not verify under its key"))?;
    if st::leaf_used(&seat, leaf) != Some(false) {
        return Err(MpcError::Refused("the seat's endorsement is on a leaf a commitment already took"));
    }
    Ok(leaf)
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
    /// A request no longer open (`state`): committed by a session, or expired.
    NotOpen { request: [u8; 32], state: u8 },
    /// Its deadline slot has passed.
    PastDeadline { request: [u8; 32], deadline: u64, slot: u64 },
    /// It does not list the seat.
    NotListed { request: [u8; 32], seat: [u8; 32] },
    /// It lists the seat, struck ([`request::STRUCK`]): an earlier attempt's release did not land
    /// from it.
    Struck { request: [u8; 32], seat: [u8; 32] },
    /// It does not let the submitter commit it ([`request::may_commit`]) at any slot.
    NotAllowed { request: [u8; 32], submitter: [u8; 32] },
    /// It lists the submitter after its first prover, whose window ([`request::PROVER_WINDOW_SLOTS`]
    /// from [`request::OPENED_SLOT`]) runs until `from`, past the finalized `slot` read.
    NotYet { request: [u8; 32], submitter: [u8; 32], from: u64, slot: u64 },
    /// The view could not be read.
    Chain { request: [u8; 32], error: MpcError },
}

impl NotServable {
    /// The refusal a seat gives for it at the endorsement.
    #[must_use]
    pub fn refusal(&self) -> &'static str {
        match self {
            Self::NotOpen { .. } => "the request is no longer open: another session committed it, or it expired",
            Self::PastDeadline { .. } => "the request's deadline has passed",
            Self::NotListed { .. } => "the request does not list this seat",
            Self::Struck { .. } => "this seat is struck from the request",
            Self::NotAllowed { .. } => "the request does not let this submitter commit it",
            Self::NotYet { .. } => "the request's first listed prover's window has not passed: this submitter may commit it only after",
            Self::Chain { .. } => "the chain view could not be read",
            Self::Absent { .. } | Self::Foreign { .. } | Self::Layout { .. } => "the request account is not a request of the program",
        }
    }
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
            Self::NotOpen { request, state } => {
                write!(f, "request {} is {}: a session runs only for an OPEN request", base58(request), request::state_name(*state))
            }
            Self::PastDeadline { request, deadline, slot } => {
                write!(f, "request {}: its deadline slot {deadline} has passed (slot {slot})", base58(request))
            }
            Self::NotListed { request, seat } => write!(f, "request {} does not list the seat {}", base58(request), base58(seat)),
            Self::Struck { request, seat } => {
                write!(f, "request {} struck the seat {}: an earlier attempt's release did not land from it", base58(request), base58(seat))
            }
            Self::NotAllowed { request, submitter } => {
                write!(
                    f,
                    "request {} does not let {} commit it (its requester in self mode, or a prover it lists)",
                    base58(request),
                    base58(submitter)
                )
            }
            Self::NotYet { request, submitter, from, slot } => write!(
                f,
                "request {} lists {} after its first prover: it may commit from slot {from} (the first prover's window), and the finalized slot is {slot}",
                base58(request),
                base58(submitter)
            ),
            Self::Chain { request, error } => write!(f, "request {}: {error}", base58(request)),
        }
    }
}

impl std::error::Error for NotServable {}

/// Before a session for `account` runs, and again before its seat endorses: it is a request
/// account of the watched program, open, not past its deadline, lists `seat`
/// ([`request::lists`]) and has not struck it ([`request::struck`]), and lets `submitter` commit
/// it at the finalized slot read ([`request::may_commit`]: a pool request's later listed prover
/// only once its first prover's window has passed, so a seat runs no session the window bars):
/// the rules `Commit` applies. Either engine (design D5). Returns it.
pub fn check_registered(
    view: &dyn ChainView,
    account: &[u8; 32],
    seat: &[u8; 32],
    submitter: &[u8; 32],
) -> core::result::Result<Registration, NotServable> {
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
    if r.state != request::OPEN {
        return Err(NotServable::NotOpen { request: at, state: r.state });
    }
    let slot = view.slot().map_err(chain)?;
    if slot >= r.deadline_slot {
        return Err(NotServable::PastDeadline { request: at, deadline: r.deadline_slot, slot });
    }
    if !request::lists(&data, seat) {
        return Err(NotServable::NotListed { request: at, seat: *seat });
    }
    if request::struck(&data, seat) {
        return Err(NotServable::Struck { request: at, seat: *seat });
    }
    match request::commit_from(&data, submitter) {
        None => return Err(NotServable::NotAllowed { request: at, submitter: *submitter }),
        Some(from) if slot < from => return Err(NotServable::NotYet { request: at, submitter: *submitter, from, slot }),
        Some(_) => {}
    }
    Ok(r)
}

/// How the chain names an ML-DSA-87 link key: Keccak-256 of its encoding
/// ([`pqtlsn_sol_wire::account::seat::LINK_KEY`], and an attestation's `LINK_KEY_HASH`).
#[must_use]
pub fn link_key_hash(link_key: &[u8]) -> [u8; 32] {
    pqtlsn_sol_wire::account::seat::link_key_hash(&pqtlsn_crypto::keccak::Keccak256, link_key)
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
/// reports another link key for the address would have to find another preimage of it. The one
/// key a prover accepts at the far end of its link ([`pqtlsn_mpc::remote::SeatKey::OnChain`]),
/// also before its request exists ([`pqtlsn_mpc::remote::prepare_prover`]).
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

/// The live seat account at `seat`, as the view shows it.
pub fn seat_account_at(view: &dyn ChainView, seat: &[u8; 32]) -> Result<Vec<u8>> {
    live_seat(view.account(seat)?.as_deref()).map(<[u8]>::to_vec)
}

/// A seat account's data as read, if it is a live seat's.
fn live_seat(seat: Option<&[u8]>) -> Result<&[u8]> {
    use pqtlsn_sol_wire::account::seat as st;
    let seat = seat.ok_or(MpcError::Refused("the seat is not an account of the program"))?;
    st::height_of(seat).ok_or(MpcError::Refused("the seat's account is not a live seat"))?;
    Ok(seat)
}

/// The seat account at `seat` holds this seat's Jorts key `key` (its public key and its height)
/// and its owner `owner` (sol-review F7): a seat works only for an account that pays the seat fee to
/// its own operator and whose key its endorsement verifies under. And it names this seat's
/// ML-DSA-87 link key `link_key`: a prover runs a session only with the key the seat account names
/// ([`opened_link_key`]), so a seat whose account names another refuses here instead of being
/// refused by every prover.
pub fn check_seat(view: &dyn ChainView, seat: &[u8; 32], key: &dyn ReleaseKey, owner: &[u8; 32], link_key: &[u8]) -> Result<()> {
    check_seat_account(view.account(seat)?.as_deref(), key, owner, link_key)
}

/// [`check_seat`] of the seat account's data as read (`None`: no account of the program there).
pub fn check_seat_account(seat: Option<&[u8]>, key: &dyn ReleaseKey, owner: &[u8; 32], link_key: &[u8]) -> Result<()> {
    use pqtlsn_sol_wire::account::seat as st;
    let seat = live_seat(seat)?;
    if seat[st::PK_SEED..st::PK_SEED + pqtlsn_sol_wire::jorts::PK_LEN] != key.public_key()[..] || seat[st::OWNER..st::OWNER + 32] != owner[..] {
        return Err(MpcError::Refused("the seat account does not hold this seat's key and owner"));
    }
    if st::height_of(seat) != Some(key.height()) {
        return Err(MpcError::Refused("the seat account records another key height than this seat's key has"));
    }
    if seat[st::LINK_KEY..st::LINK_KEY + 32] != link_key_hash(link_key) {
        return Err(MpcError::Refused("the seat account names another link key than this seat's"));
    }
    Ok(())
}

/// The request pays the seat at least the least its operator works for (design ruling R6), by the
/// rule every party prices with ([`Floors::floor`]): `fees.base`, or for a request under the
/// response check ([`request::CHECK_TAGS`]) the larger of it and `fees.checked`, and `fees.per_kb`
/// for each started KiB of a pool request's template ([`Registration::template_len`]). The fee is
/// fixed in the request account at creation, so a seat refuses before any work rather than after
/// it.
pub fn check_seat_fee(reg: &Registration, fees: &Floors) -> Result<()> {
    if reg.seat_fee < fees.floor(reg.asked()).total {
        return Err(MpcError::Refused("the request's seat fee is below this seat's minimum"));
    }
    Ok(())
}

/// The part of every commit window that does not grow with the response: the seat's finalized
/// read trails the cluster by at most [`FINALITY_SLOTS`], and the endorsement's way to the prover
/// with the prover's reads before its first transaction
/// ([`pqtlsn_sol_wire::timing::ENDORSED_READS_MS`]) lasts 43 slots more at the fastest slot:
/// `FINALITY_SLOTS + lasting(ENDORSED_READS_MS)`, 75.
pub const COMMIT_BASE: u64 = 75;

/// Slots a seat's endorsement gives the prover to land the commitment of `records_len` bytes of
/// response records: [`COMMIT_BASE`] and the upload's own [`crate::commit::slots_for_upload`]. The
/// commit-by slot it signs is `min(finalized slot + commit_window, deadline)` ([`commit_by`]), and
/// `Commit` lands strictly before it. One small record: 399 slots, at least 60 s (86 s at the
/// 215 ms measured on mainnet-beta); the largest buffer: [`request::MAX_COMMIT_WINDOW_SLOTS`],
/// which the program's statement skew ([`request::STATEMENT_SKEW`]) covers. A prover's client
/// sizes its default deadline from the same numbers.
#[must_use]
pub fn commit_window(records_len: usize) -> u64 {
    COMMIT_BASE + crate::commit::slots_for_upload(records_len)
}

/// The longest a slot takes in the wall-clock bounds derived from slot counts ([`commit_wait`],
/// [`release_wait`], [`hold_wait`]): [`pqtlsn_sol_wire::timing::SLOWEST_SLOT_MS`].
pub const SLOT_TIME: Duration = Duration::from_millis(pqtlsn_sol_wire::timing::SLOWEST_SLOT_MS);

/// The commit-by slot a seat signs when it endorses `records_len` bytes of response records at
/// finalized slot `finalized` for a request whose deadline slot is `deadline`: `min(finalized +
/// commit_window(records_len), deadline)`. Refused when that leaves no slot past the finalized lag
/// for a commitment to land in: the endorsement would spend a leaf for nothing.
pub fn commit_by(finalized: u64, deadline: u64, records_len: usize) -> Result<u64> {
    let by = finalized.saturating_add(commit_window(records_len)).min(deadline);
    if !lands_before(finalized, 0, by) {
        return Err(MpcError::Refused("the request's deadline leaves no slot for a commitment to land"));
    }
    Ok(by)
}

/// Whether a transaction sent now, `after` slots of other transactions after a finalized read
/// showed slot `finalized`, can still land strictly before `commit_by`: `finalized +
/// FINALITY_SLOTS + after < commit_by`.
#[must_use]
pub const fn lands_before(finalized: u64, after: u64, commit_by: u64) -> bool {
    finalized.saturating_add(FINALITY_SLOTS).saturating_add(after) < commit_by
}

/// The longest commit window, the largest buffer's ([`request::MAX_COMMIT_WINDOW_SLOTS`]), in
/// wall-clock time at [`SLOT_TIME`] a slot, the finalized lag included: the most a seat waits from
/// its endorsement until a finalized slot past its commit-by slot shows.
#[must_use]
pub fn commit_wait() -> Duration {
    SLOT_TIME * (request::MAX_COMMIT_WINDOW_SLOTS + FINALITY_SLOTS) as u32
}

/// The release window ([`request::RELEASE_WINDOW_SLOTS`]) in wall-clock time at [`SLOT_TIME`] a
/// slot, the finalized lag included.
#[must_use]
pub fn release_wait() -> Duration {
    SLOT_TIME * (request::RELEASE_WINDOW_SLOTS + FINALITY_SLOTS) as u32
}

/// The longest a chain-ordered session's release phase lasts at its seat
/// ([`pqtlsn_mpc::release::SeatHold::wait`], which extends the link's phase deadline by it): the
/// wait for the commitment, then the release window. A prover's link waits as long for the seat's
/// signature.
#[must_use]
pub fn hold_wait() -> Duration {
    commit_wait() + release_wait()
}

/// The `EXPIRY` slot of the live seat account at `seat`: the last slot its key releases in.
pub fn seat_expiry(view: &dyn ChainView, seat: &[u8; 32]) -> Result<u64> {
    use pqtlsn_sol_wire::account::seat as st;
    Ok(u64::from_le_bytes(seat_account_at(view, seat)?[st::EXPIRY..st::EXPIRY + 8].try_into().expect("8 bytes")))
}

/// Whether the request account `r` holds the commitment `e` endorsed: this instance and attempt,
/// this seat, the statement, `R`, the lock and the commit-by slot.
#[must_use]
pub fn holds(r: &Registration, e: &Endorsement) -> bool {
    r.committed()
        && r.instance == e.instance
        && r.attempt == e.attempt
        && r.seat == e.seat
        && r.statement_digest == e.statement_digest
        && r.resp_commit == e.resp_commit
        && r.release_lock == e.lock
        && r.commit_by == e.commit_by
}

/// Wait until request `e.request` holds the commitment `e` endorsed ([`holds`]) and return it, or
/// until nothing can commit `e` any more. Each round reads the finalized slot first, then the
/// account: a commitment `Commit` took strictly before `e.commit_by` is final once a finalized slot
/// at or past `e.commit_by` is, so an account read after such a slot that does not hold it never
/// will, and only then does the wait end without it. This instance of the request
/// ([`Registration::instance`]) committed by another session, or reopened past this attempt
/// (which only a commitment of it can be), is [`OTHER_COMMITMENT`] at once (an attempt is committed
/// once). A failed read, no account, or an account of another instance (the
/// address closed and made again, which follows this instance's deadline, past `e.commit_by`)
/// teaches nothing by itself. Only the chain ends the wait while it answers, however slow its
/// slots; a view that answers nothing for [`hold_wait`] in a row (the whole of a hold's windows at
/// [`SLOT_TIME`] a slot) ends it with its error, the token still journaled, and [`recover`] then
/// releases it by the chain's bounds once reads return. Waits poll together at one rate
/// ([`WAIT_ROUNDS_PER_POLL`]).
pub fn wait_committed(view: &dyn ChainView, e: &Endorsement, poll: Duration) -> Result<Registration> {
    wait_committed_within(view, e, poll, hold_wait())
}

/// [`wait_committed`] ended by a run of failed reads `backstop` long.
fn wait_committed_within(view: &dyn ChainView, e: &Endorsement, poll: Duration, backstop: Duration) -> Result<Registration> {
    let waiting = Waiting::start();
    let mut unread: Option<Instant> = None;
    loop {
        let slot = view.slot();
        let read = view.account(&e.request).map(|a| a.as_deref().and_then(Registration::read).filter(|r| r.instance == e.instance));
        if let Ok(Some(r)) = &read {
            if r.attempt > e.attempt {
                return Err(MpcError::Refused(OTHER_COMMITMENT));
            }
            if r.committed() {
                if !holds(r, e) {
                    return Err(MpcError::Refused(OTHER_COMMITMENT));
                }
                // The program refuses a late commitment; a seat does not rest on that alone.
                if r.commit_slot >= r.commit_by {
                    return Err(MpcError::Refused("the commitment came at or after the seat's commit-by slot"));
                }
                return Ok(*r);
            }
        }
        match (slot, read) {
            (Ok(s), Ok(_)) if s >= e.commit_by => return Err(MpcError::Refused("the seat's commit-by slot passed without its commitment")),
            (Ok(_), Ok(_)) => unread = None,
            (Err(err), _) | (_, Err(err)) => {
                if unread.get_or_insert_with(Instant::now).elapsed() >= backstop {
                    return Err(err);
                }
            }
        }
        sleep(waiting.pace(poll));
    }
}

/// Rounds that every wait for a commitment in this process together makes per poll interval:
/// each wait makes one round every `poll * waits / 4`, so the waits' load on the RPC stays one
/// rate however many endorsed sessions wait, and a lone wait sees its commitment within a quarter
/// poll (125 ms at the stock 500 ms) instead of a whole one, on every request's path. A seat's waits
/// are at most [`MAX_WAITS`] (it endorses no further session while that many run, plus the
/// sessions it admitted that were already past that check): at the stock 500 ms poll a wait reads
/// the chain at least every 128 s, inside the release window of 600 slots that starts at the
/// commit-by slot, so a commitment in the commit window's last slot is still released. A hold
/// whose commitment landed posts at its own poll ([`post_until_seen`]): it is a committed request
/// that pays this seat.
pub const WAIT_ROUNDS_PER_POLL: usize = 4;

/// The most waits for a commitment a seat process runs before it endorses no further session
/// ([`ChainHold::endorse`] refuses): the bound [`WAIT_ROUNDS_PER_POLL`] rests on. It was its key's
/// leaves while a key had 1,023 endorsements; a key of `jorts::SEAT_HEIGHT` has 65,535, so the
/// bound is its own. Each wait lasts one commit window at most (`request::MAX_COMMIT_WINDOW_SLOTS`,
/// at most 953 s at the slowest slot), so a seat reaches it only past one endorsement a second.
pub const MAX_WAITS: usize = 1_023;

// The endorsement a hold hands the notary core fits what the core carries (its tallest, a key of
// `jorts::MAX_HEIGHT`, zero-padded to one size: `release::ENDORSEMENT_LEN`).
const _: () = assert!(pqtlsn_sol_wire::release::ENDORSEMENT_LEN <= pqtlsn_mpc::release::MAX_ENDORSEMENT);

/// Waits for a commitment running in this process.
static WAITING: AtomicUsize = AtomicUsize::new(0);

/// One wait for a commitment, counted in [`WAITING`] for its life.
struct Waiting;

impl Waiting {
    fn start() -> Self {
        WAITING.fetch_add(1, Ordering::SeqCst);
        Self
    }

    /// The pause after a round: `poll` times the waits running, over [`WAIT_ROUNDS_PER_POLL`].
    fn pace(&self, poll: Duration) -> Duration {
        let waits = WAITING.load(Ordering::SeqCst).max(1);
        poll.saturating_mul(u32::try_from(waits).unwrap_or(u32::MAX)) / WAIT_ROUNDS_PER_POLL as u32
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether the program takes the seat's release for `r` now (until its release window ends):
/// committed, not yet released.
#[must_use]
pub fn takes_releases(r: &Registration) -> bool {
    r.state == request::COMMITTED && !r.settled
}

/// How long a seat waits for a release it posted to show in its view before it posts the same
/// release again (finalized trails the newest slot by at most `FINALITY_SLOTS`, 32: at most 19 s at
/// the slowest slot, and 0 to 2 slots on the clusters measured).
pub const REPOST_AFTER: Duration = Duration::from_secs(20);

/// Post the seat's release for the instance and attempt `at` of `request` and post the same release again
/// until the request account shows it in the view. A post that was confirmed on a fork the cluster
/// then dropped never reaches the canonical chain; a post the RPC lost never lands at all; only the
/// account says the release is there. A failed post is not final either (the first may have
/// landed meanwhile, and the program refuses a second): what decides is the account. Each round
/// reads the finalized slot, then the account, and posts only when both were read, the request
/// still takes the release and the slot is not past `release_end` (review A6: a release that
/// cannot land discloses the token for nothing). Refused when the account shows the request
/// settled or expired without the release, another instance at the address (made only after
/// this one settled), another attempt (reopened once `release_end` passed), or a slot past
/// `release_end` (the last post's error, if any, is returned
/// then). A failed read teaches nothing; only the chain ends the posting while it answers, and a
/// view that answers nothing for [`hold_wait`] in a row ends it with its error (the journaled
/// token is then [`recover`]'s).
#[allow(clippy::too_many_arguments)]
pub fn post_until_seen(
    view: &dyn ChainView,
    releaser: &dyn Releaser,
    request: &[u8; 32],
    at: (u64, u32),
    masked: &[u8; 32],
    token: &[u8; 32],
    release_end: u64,
    poll: Duration,
    repost: Duration,
) -> Result<()> {
    post_until_seen_with(view, &|| releaser.release(request, masked, token), request, at, release_end, poll, repost, hold_wait())
}

/// [`post_until_seen`] for any posting of the seat's release (`post`), ended by a run of failed
/// reads `backstop` long.
#[allow(clippy::too_many_arguments)]
pub fn post_until_seen_with(
    view: &dyn ChainView,
    post: &dyn Fn() -> Result<()>,
    request: &[u8; 32],
    (instance, attempt): (u64, u32),
    release_end: u64,
    poll: Duration,
    repost: Duration,
    backstop: Duration,
) -> Result<()> {
    let mut last = None;
    let mut posted: Option<Instant> = None;
    let mut unread: Option<Instant> = None;
    loop {
        let slot = view.slot();
        let read = view.account(request).map(|a| a.as_deref().and_then(Registration::read));
        if let Ok(Some(r)) = &read {
            if r.instance != instance {
                return Err(MpcError::Refused("the request was settled and closed without the seat's release"));
            }
            if r.attempt != attempt {
                return Err(MpcError::Refused("the request was reopened without the seat's release"));
            }
            if r.released() {
                return Ok(());
            }
            if !takes_releases(r) {
                return Err(MpcError::Refused("the request settled or expired without the seat's release"));
            }
        }
        match (slot, read) {
            (Ok(s), Ok(_)) if s > release_end => return Err(last.unwrap_or(MpcError::Refused("the release did not land in its window"))),
            (Ok(_), Ok(Some(_))) => unread = None,
            (Ok(_), Ok(None)) => {
                unread.get_or_insert_with(Instant::now);
            }
            (Err(err), _) | (_, Err(err)) => {
                if unread.get_or_insert_with(Instant::now).elapsed() >= backstop {
                    return Err(last.unwrap_or(err));
                }
            }
        }
        if unread.is_none() && posted.is_none_or(|p| p.elapsed() >= repost) {
            posted = Some(Instant::now());
            last = post().err().or(last);
        } else {
            sleep(poll);
        }
    }
}

/// A session a seat endorsed before a restart and still releases ([`pending_releases`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pending {
    pub endorsement: Endorsement,
    pub token: [u8; pqtlsn_sol_wire::release::TOKEN_LEN],
    pub masked: [u8; pqtlsn_sol_wire::release::MASKED_LEN],
}

/// What a seat process starting up still owes from its release journal: each authenticated-engine
/// session it endorsed whose request, this instance and attempt of it, holds exactly that
/// commitment ([`holds`]) and still takes the release before its window ends, or is still open
/// before the commit-by slot (the prover may yet commit). A session whose attempt was reopened is
/// owed nothing: its commitment is gone, and no later attempt takes its endorsement. A seat that restarted between its endorsement and
/// its release releases these with [`release_pending`]. An asymmetric-engine session is never
/// released this way: its seat releases only after the prover's proof verified in the session,
/// which the restart ended, and such a commitment expires unreleased with nobody logged. Read
/// errors are returned: the caller tries again.
pub fn pending_releases(journal: &dyn Journal, view: &dyn ChainView) -> Result<Vec<Pending>> {
    let slot = view.slot()?;
    let mut out: Vec<Pending> = Vec::new();
    for j in journal.entries() {
        if !out.iter().any(|p| p.endorsement == j.endorsement) && owed(&j, slot, view)? == Some(true) {
            out.push(Pending { endorsement: j.endorsement, token: j.token, masked: j.masked });
        }
    }
    Ok(out)
}

/// Whether the journaled session `j` is owed a release ([`pending_releases`]) at finalized slot
/// `slot`: `Some(false)` once it never can be again (the window closed, the request concluded, was
/// committed by another session, reopened past this attempt or made again at its address, or its
/// commit-by slot passed uncommitted; or the session is asymmetric, which only its own hold
/// releases); `None` while the view shows no request of this instance and attempt to judge by (no
/// account, or an attempt older than the endorsed one), which the window's end settles.
fn owed(j: &Journaled, slot: u64, view: &dyn ChainView) -> Result<Option<bool>> {
    let e = &j.endorsement;
    if j.engine != pqtlsn_wire::statement::ENGINE_AUTHENTICATED || slot > request::release_end(e.commit_by) {
        return Ok(Some(false));
    }
    let Some(r) = view.account(&e.request)?.as_deref().and_then(Registration::read) else { return Ok(None) };
    Ok(match r.attempt.cmp(&e.attempt) {
        _ if r.instance != e.instance => Some(false),
        std::cmp::Ordering::Greater => Some(false),
        std::cmp::Ordering::Less => None,
        std::cmp::Ordering::Equal if r.committed() => Some(holds(&r, e) && takes_releases(&r)),
        std::cmp::Ordering::Equal => Some(r.state == request::OPEN && slot < e.commit_by),
    })
}

/// The release locks whose releases this process may post now: each held by one [`ReleaseClaim`],
/// a session's hold ([`ChainHold`]) from its endorsement until it drops, or a release [`recover`]
/// owes. A lock is a fresh token's, so it names one endorsed session in every process; the release
/// journal's file lock keeps the journal in one process.
static RELEASING: Mutex<Vec<[u8; 32]>> = Mutex::new(Vec::new());

/// This process's one claim on posting the release of a lock ([`RELEASING`]), given back when
/// dropped: so a hold and a recovery pass never post one release at once, nor two passes.
#[derive(Debug)]
pub struct ReleaseClaim([u8; 32]);

impl ReleaseClaim {
    /// The claim on `lock`, unless this process holds it already.
    #[must_use]
    pub fn take(lock: &[u8; 32]) -> Option<Self> {
        let mut held = RELEASING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if held.contains(lock) {
            return None;
        }
        held.push(*lock);
        Some(Self(*lock))
    }
}

impl Drop for ReleaseClaim {
    fn drop(&mut self) {
        RELEASING.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|l| *l != self.0);
    }
}

/// What a [`recover`] pass found.
#[derive(Debug)]
pub struct Recovered {
    /// The releases owed and no hold or earlier pass of this process is posting, each claimed
    /// for whoever posts it ([`release_pending`]).
    pub owed: Vec<(Pending, ReleaseClaim)>,
    /// The journal lines dropped: sessions nothing can release any more.
    pub forgotten: usize,
}

/// One pass of a seat process's recovery over its release journal, run at start and then
/// periodically for the process's life (`pqtlsn-sol seat run`), so a session whose hold ended
/// while the chain could not be read is still released once reads return, inside its window. A
/// session whose release this process is posting now (a live hold, or an earlier pass's) is left
/// to it. Every other session is either owed ([`pending_releases`]) and returned claimed, or can
/// never be released any more and its line is dropped from the journal
/// ([`ReleaseJournal::forget`]): its token and masked secret are kept no longer than they can be
/// used. Read errors are returned and nothing is dropped: the caller tries again.
pub fn recover(journal: &ReleaseJournal, view: &dyn ChainView) -> Result<Recovered> {
    let entries = journal.entries();
    if entries.is_empty() {
        return Ok(Recovered { owed: Vec::new(), forgotten: 0 });
    }
    let slot = view.slot()?;
    let (mut owed_now, mut dead) = (Vec::new(), Vec::new());
    for j in entries {
        let Some(claim) = ReleaseClaim::take(&j.endorsement.lock) else { continue };
        match owed(&j, slot, view)? {
            Some(true) => owed_now.push((Pending { endorsement: j.endorsement, token: j.token, masked: j.masked }, claim)),
            Some(false) => dead.push(j.endorsement.lock),
            None => {}
        }
    }
    let forgotten = journal.forget(&dead).map_err(|_| MpcError::Protocol("release journal"))?;
    Ok(Recovered { owed: owed_now, forgotten })
}

/// Release `p` ([`pending_releases`]): wait for its commitment as the session would have
/// ([`wait_committed`]), then post the release until the view shows it ([`post_until_seen`]).
pub fn release_pending(p: &Pending, view: &dyn ChainView, releaser: &dyn Releaser, poll: Duration) -> Result<()> {
    let e = &p.endorsement;
    wait_committed(view, e, poll)?;
    post_until_seen(view, releaser, &e.request, (e.instance, e.attempt), &p.masked, &p.token, request::release_end(e.commit_by), poll, REPOST_AFTER)
}

#[cfg(any(test, feature = "test-chain"))]
/// An in-memory chain for tests: accounts by address, a finalized slot, and the program's
/// `Commit` and `Release` as `sol/program/src/process.rs` takes them, as far as a seat's tests
/// need them ([`FakeCommitter`], [`Releaser`]): the first valid commitment wins, strictly before
/// the commit-by slot its endorsement signed (itself at most the deadline), for the request's
/// instance, of records hashing to the endorsed `R`, from a seat whose key outlives the release
/// window; a release takes the token of the stored lock until the release end of the stored
/// commit-by slot, from a seat whose key has not expired.
#[derive(Default)]
pub struct FakeChain {
    pub cluster: Cluster,
    pub accounts: Mutex<HashMap<[u8; 32], Vec<u8>>>,
    pub slot: Mutex<u64>,
    /// The commitments posted, finalized or not: `(account, digest, finalized)`.
    pub pending: Mutex<Vec<([u8; 32], [u8; 32], bool)>>,
    /// The seats request accounts registered from now on list ([`FakeChain::add_seat`] adds one).
    pub seats: Mutex<Vec<[u8; 32]>>,
    /// Post commitments without ever finalizing them (a confirmed-but-unfinalized commitment).
    pub never_finalize: Mutex<bool>,
    /// The releases taken: `(request, masked secret, token)`.
    pub releases: Mutex<Vec<([u8; 32], [u8; 32], [u8; 32])>>,
}

#[cfg(any(test, feature = "test-chain"))]
/// The program's `Commit` on a [`FakeChain`], signed by `submitter`.
pub struct FakeCommitter {
    pub chain: Arc<FakeChain>,
    pub submitter: [u8; 32],
}

#[cfg(any(test, feature = "test-chain"))]
impl FakeChain {
    fn edit(&self, address: &[u8; 32], f: impl FnOnce(&mut Vec<u8>)) {
        if let Some(b) = self.accounts.lock().unwrap().get_mut(address) {
            f(b);
        }
    }

    /// Set the request's [`request::SEAT_FEE`] ([`FakeChain::register`] makes it 0).
    pub fn set_seat_fee(&self, address: [u8; 32], fee: u64) {
        self.edit(&address, |b| b[request::SEAT_FEE..request::SEAT_FEE + 8].copy_from_slice(&fee.to_le_bytes()));
    }

    /// Set the request's [`request::CHECK`].
    pub fn set_check(&self, address: [u8; 32], check: u8) {
        self.edit(&address, |b| b[request::CHECK] = check);
    }

    /// Set the suite the request declares ([`request::SUITE`]).
    pub fn set_suite(&self, address: [u8; 32], suite: u8) {
        self.edit(&address, |b| b[request::SUITE] = suite);
    }

    /// Make the request its requester's own ([`request::MODE_SELF`]): only the requester commits,
    /// under either engine ([`request::ENGINES_ANY`], what a client writes for one).
    pub fn set_self_mode(&self, address: [u8; 32]) {
        self.edit(&address, |b| {
            b[request::MODE] = request::MODE_SELF;
            b[request::ENGINES] = request::ENGINES_ANY;
        });
    }

    /// Set the request's [`request::ENGINES`] ([`FakeChain::register`] makes it
    /// [`request::ENGINES_AUTHENTICATED_ONLY`]).
    pub fn set_engines(&self, address: [u8; 32], engines: u8) {
        self.edit(&address, |b| b[request::ENGINES] = engines);
    }

    /// Set the request's [`request::TEMPLATE_LEN`] (the length of its template buffer's template).
    pub fn set_template_len(&self, address: [u8; 32], len: u16) {
        self.edit(&address, |b| b[request::TEMPLATE_LEN..request::TEMPLATE_LEN + 2].copy_from_slice(&len.to_le_bytes()));
    }

    /// The program's `Reopen` of `address` at the chain's slot: a committed request that no release
    /// concluded, with `release_end(COMMIT_BY) < slot < DEADLINE_SLOT`, goes back to OPEN for the
    /// next attempt (`ATTEMPT + 1`), its committed fields zeroed and its buffer let go; under the
    /// authenticated engine its serving seat is struck. Whether it reopened.
    pub fn reopen(&self, address: [u8; 32]) -> bool {
        let slot = *self.slot.lock().unwrap();
        let mut accounts = self.accounts.lock().unwrap();
        let Some(b) = accounts.get_mut(&address) else { return false };
        let u = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        if b[request::STATE] != request::COMMITTED
            || b[request::SETTLED] != 0
            || slot <= request::release_end(u(b, request::COMMIT_BY))
            || slot >= u(b, request::DEADLINE_SLOT)
        {
            return false;
        }
        if b[request::ENGINE] == pqtlsn_wire::statement::ENGINE_AUTHENTICATED {
            let seat: [u8; 32] = b[request::SEAT..request::SEAT + 32].try_into().unwrap();
            if let Some(i) = request::seats(b).and_then(|s| s.iter().position(|x| *x == seat)) {
                b[request::STRUCK] |= 1 << i;
            }
        }
        for at in [
            request::SEAT,
            request::STATEMENT_DIGEST,
            request::RESP_COMMIT,
            request::SATS_COMMIT,
            request::SEAT_OWNER,
            request::PAD,
            request::MASKED_COMMIT,
            request::BUFFER,
            request::RELEASE_LOCK,
            request::SUBMITTER,
        ] {
            b[at..at + 32].fill(0);
        }
        b[request::SEALED_PAD..request::SEALED_PAD + request::SEALED_PAD_LEN].fill(0);
        b[request::ENGINE] = 0;
        b[request::COMMIT_BY..request::COMMIT_BY + 8].fill(0);
        b[request::COMMIT_SLOT..request::COMMIT_SLOT + 8].fill(0);
        b[request::N_RECORDS..request::N_RECORDS + 4].fill(0);
        b[request::BUFFER_LEN..request::BUFFER_LEN + 4].fill(0);
        let attempt = u32::from_le_bytes(b[request::ATTEMPT..request::ATTEMPT + 4].try_into().unwrap()) + 1;
        b[request::ATTEMPT..request::ATTEMPT + 4].copy_from_slice(&attempt.to_le_bytes());
        b[request::STATE] = request::OPEN;
        true
    }

    /// The program's `Settle` of an unreleased `address` at the chain's slot, as far as the state
    /// goes (the fake chain holds no escrow): an OPEN request past its deadline slot, or whose listed
    /// seats are all struck, expires uncommitted; a COMMITTED one expires only once its slot is
    /// past `release_end(COMMIT_BY)` and at or past its deadline (before the deadline only `Reopen`
    /// acts). The state it settled in.
    pub fn settle(&self, address: [u8; 32]) -> Option<u8> {
        let slot = *self.slot.lock().unwrap();
        let mut accounts = self.accounts.lock().unwrap();
        let b = accounts.get_mut(&address)?;
        let u = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        let deadline = u(b, request::DEADLINE_SLOT);
        let (state, code) = match b[request::STATE] {
            request::OPEN if slot > deadline || request::all_struck(b) => (request::EXPIRED, request::EXPIRED_UNCOMMITTED),
            request::COMMITTED if slot > request::release_end(u(b, request::COMMIT_BY)) && slot >= deadline => {
                let by_seat = b[request::ENGINE] == pqtlsn_wire::statement::ENGINE_AUTHENTICATED;
                (request::EXPIRED, if by_seat { request::EXPIRED_UNRELEASED_BY_SEAT } else { request::EXPIRED_UNRELEASED })
            }
            _ => return None,
        };
        if b[request::SETTLED] != 0 {
            return None;
        }
        b[request::STATE] = state;
        b[request::SETTLED] = 1;
        b[request::RESULT_CODE..request::RESULT_CODE + 4].copy_from_slice(&code.to_le_bytes());
        b[request::SETTLE_SLOT..request::SETTLE_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        Some(state)
    }

    /// Set the seats the request lists ([`request::SEATS`]).
    pub fn set_seats(&self, address: [u8; 32], seats: &[[u8; 32]]) {
        self.edit(&address, |b| {
            b[request::N_SEATS] = seats.len() as u8;
            b[request::SEATS..request::SEATS + 32 * request::MAX_SEATS].fill(0);
            for (i, s) in seats.iter().enumerate() {
                b[request::SEATS + 32 * i..request::SEATS + 32 * (i + 1)].copy_from_slice(s);
            }
        });
    }

    /// Set the request's [`request::STATE`].
    pub fn set_state(&self, address: [u8; 32], state: u8) {
        self.edit(&address, |b| b[request::STATE] = state);
    }

    /// List the provers that may commit the pool request ([`request::PROVERS`]: the first at
    /// once, the others from [`request::OPENED_SLOT`] + [`request::PROVER_WINDOW_SLOTS`]); none:
    /// any.
    pub fn set_provers(&self, address: [u8; 32], provers: &[[u8; 32]]) {
        self.edit(&address, |b| {
            b[request::PROVERS..request::PROVERS + 32 * request::MAX_PROVERS].fill(0);
            b[request::N_PROVERS] = provers.len() as u8;
            for (i, p) in provers.iter().enumerate() {
                b[request::PROVERS + 32 * i..request::PROVERS + 32 * (i + 1)].copy_from_slice(p);
            }
        });
    }

    /// Set the slot the request was last opened at ([`request::OPENED_SLOT`]), as a `Reopen` at
    /// `slot` does.
    pub fn set_opened(&self, address: [u8; 32], slot: u64) {
        self.edit(&address, |b| b[request::OPENED_SLOT..request::OPENED_SLOT + 8].copy_from_slice(&slot.to_le_bytes()));
    }

    /// An open pool request at `address` by `requester` for the request template of digest
    /// `template`, any prover, one query, joint, authenticated-only (the program's only engines
    /// for a pool request; [`FakeChain::set_self_mode`] for one that allows either), listing the
    /// seats added so far, created at the chain's slot (its instance, [`request::CREATED_SLOT`]),
    /// its first attempt.
    pub fn register(&self, address: [u8; 32], requester: [u8; 32], deadline_slot: u64, template: [u8; 32]) {
        let mut b = vec![0u8; request::HEAD_LEN];
        b[..8].copy_from_slice(&request::MAGIC);
        let now = self.slot.lock().unwrap().to_le_bytes();
        b[request::CREATED_SLOT..request::CREATED_SLOT + 8].copy_from_slice(&now);
        b[request::OPENED_SLOT..request::OPENED_SLOT + 8].copy_from_slice(&now);
        b[request::STATE] = request::OPEN;
        b[request::MODE] = request::MODE_POOL;
        b[request::ENGINES] = request::ENGINES_AUTHENTICATED_ONLY;
        b[request::SUITE] = request::SUITE_CHACHA20_POLY1305;
        b[request::TEMPLATE..request::TEMPLATE + 32].copy_from_slice(&template);
        b[request::N_QUERIES] = 1;
        b[request::REQUESTER..request::REQUESTER + 32].copy_from_slice(&requester);
        b[request::DEADLINE_SLOT..request::DEADLINE_SLOT + 8].copy_from_slice(&deadline_slot.to_le_bytes());
        self.accounts.lock().unwrap().insert(address, b);
        self.set_limits(address, 1, request::LARGEST_RECORDS, request::MAX_BUFFER);
        let seats = self.seats.lock().unwrap().clone();
        self.set_seats(address, &seats);
    }

    /// The request at `address` sends `n` requests under the response limits `records` and
    /// `bytes` (a request created declaring none has the largest: [`Self::register`]'s).
    pub fn set_limits(&self, address: [u8; 32], n: u8, records: u16, bytes: u32) {
        self.edit(&address, |b| {
            b[request::N_REQUESTS] = n;
            b[request::MAX_RESPONSE_RECORDS..request::MAX_RESPONSE_RECORDS + 2].copy_from_slice(&records.to_le_bytes());
            b[request::MAX_RESPONSE_BYTES..request::MAX_RESPONSE_BYTES + 4].copy_from_slice(&bytes.to_le_bytes());
        });
    }

    /// `cfg` set to run the request at `address` ([`Registration::configure`]).
    pub fn configure(&self, address: &[u8; 32], cfg: &mut pqtlsn_mpc::session::Config) {
        let d = self.accounts.lock().unwrap().get(address).cloned().expect("a registered request");
        Registration::read(&d).expect("a request account").configure(cfg);
    }

    /// A seat at `address` owned by `owner` with the Jorts public key `pk` of `height` and the
    /// ML-DSA-87 link key `link_key`; the request accounts registered afterwards list it (beside
    /// any listed before).
    pub fn add_seat(&self, address: [u8; 32], owner: [u8; 32], pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN], height: usize, link_key: &[u8]) {
        use pqtlsn_sol_wire::account::seat as st;
        let mut b = vec![0u8; st::len(height)];
        b[..8].copy_from_slice(&st::MAGIC);
        b[st::HEIGHT] = height as u8;
        b[st::OWNER..st::OWNER + 32].copy_from_slice(&owner);
        b[st::PK_SEED..st::PK_SEED + pk.len()].copy_from_slice(&pk);
        b[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        b[st::LINK_KEY..st::LINK_KEY + 32].copy_from_slice(&link_key_hash(link_key));
        b[st::FIRST_PK_SEED..st::FIRST_PK_SEED + pk.len()].copy_from_slice(&pk);
        self.accounts.lock().unwrap().insert(address, b);
        let mut seats = self.seats.lock().unwrap();
        if !seats.contains(&address) {
            seats.push(address);
        }
    }

    /// A seat as the program's `CreateSeat` makes it: at the address its owner `owner`, this
    /// view's genesis, first Jorts key `pk` of `height`, `expiry` and link key `link_key` derive
    /// under this view's program, holding them; the request accounts registered afterwards list it.
    /// Returns the address.
    pub fn create_seat(&self, owner: [u8; 32], pk: [u8; pqtlsn_sol_wire::jorts::PK_LEN], height: usize, expiry: u64, link_key: &[u8]) -> [u8; 32] {
        use pqtlsn_sol_wire::account::seat as st;
        let created = st::created(&self.cluster.genesis, &pk, height as u8, expiry, &link_key_hash(link_key));
        let digest = st::digest(&pqtlsn_crypto::keccak::Keccak256, &owner, &created).expect("CREATE_LEN bytes");
        let (address, bump) =
            crate::soltx::find_program_address(&[pqtlsn_sol_wire::account::SEAT_SEED, &digest], &self.cluster.program_id).expect("a seat address");
        self.add_seat(address, owner, pk, height, link_key);
        self.edit(&address, |b| {
            b[st::DIGEST..st::DIGEST + 32].copy_from_slice(&digest);
            b[st::GENESIS..st::GENESIS + 32].copy_from_slice(&self.cluster.genesis);
            b[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
            b[st::FIRST_EXPIRY..st::FIRST_EXPIRY + 8].copy_from_slice(&expiry.to_le_bytes());
            b[st::BUMP] = bump;
        });
        address
    }

    /// Write the commitment of `e` (its request, seat, statement, `R`, lock and commit-by slot)
    /// by `submitter` of a session under `engine` (a statement's engine byte) as the program's
    /// `Commit` records it, without the signature and pad checks of [`FakeCommitter`] (for a test
    /// that puts another session's commitment there): only while the request, the instance and
    /// attempt `e` names, is open, the slot strictly before `e.commit_by` and that at most the
    /// deadline; finalized unless [`FakeChain::never_finalize`].
    pub fn post_commitment_under(&self, e: &Endorsement, engine: u8, submitter: &[u8; 32], n_records: u32, pad: &[u8; 32]) -> bool {
        let mut accounts = self.accounts.lock().unwrap();
        let Some(b) = accounts.get_mut(&e.request) else { return false };
        let slot = *self.slot.lock().unwrap();
        let u = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        if b[request::STATE] != request::OPEN
            || u(request::CREATED_SLOT) != e.instance
            || u32::from_le_bytes(b[request::ATTEMPT..request::ATTEMPT + 4].try_into().unwrap()) != e.attempt
            || slot >= e.commit_by
            || e.commit_by > u(request::DEADLINE_SLOT)
        {
            return false;
        }
        let finalized = !*self.never_finalize.lock().unwrap();
        self.pending.lock().unwrap().push((e.request, e.statement_digest, finalized));
        if finalized {
            b[request::STATE] = request::COMMITTED;
            for (at, v) in [
                (request::SUBMITTER, submitter),
                (request::SEAT, &e.seat),
                (request::STATEMENT_DIGEST, &e.statement_digest),
                (request::RELEASE_LOCK, &e.lock),
                (request::RESP_COMMIT, &e.resp_commit),
                (request::PAD, pad),
            ] {
                b[at..at + 32].copy_from_slice(v);
            }
            b[request::N_RECORDS..request::N_RECORDS + 4].copy_from_slice(&n_records.to_le_bytes());
            b[request::COMMIT_SLOT..request::COMMIT_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
            b[request::COMMIT_BY..request::COMMIT_BY + 8].copy_from_slice(&e.commit_by.to_le_bytes());
            b[request::ENGINE] = engine;
        }
        true
    }

    /// [`FakeChain::post_commitment_under`] of an authenticated-engine session.
    pub fn post_commitment(&self, e: &Endorsement, submitter: &[u8; 32], n_records: u32, pad: &[u8; 32]) -> bool {
        self.post_commitment_under(e, pqtlsn_wire::statement::ENGINE_AUTHENTICATED, submitter, n_records, pad)
    }

    /// A sealed request's commitment, as `Commit` records it beside the rest: the statement's
    /// masked-secret commitment and the sealed pad.
    pub fn post_sealed(&self, address: &[u8; 32], masked_commit: &[u8; 32], sealed_pad: &[u8; request::SEALED_PAD_LEN]) {
        if let Some(b) = self.accounts.lock().unwrap().get_mut(address) {
            b[request::MASKED_COMMIT..request::MASKED_COMMIT + 32].copy_from_slice(masked_commit);
            b[request::SEALED_PAD..request::SEALED_PAD + request::SEALED_PAD_LEN].copy_from_slice(sealed_pad);
        }
    }

    /// The pad a commitment for `address` carried.
    pub fn pad(&self, address: &[u8; 32]) -> Option<[u8; 32]> {
        let accounts = self.accounts.lock().unwrap();
        let b = accounts.get(address)?;
        (b[request::STATE] != request::OPEN).then(|| b[request::PAD..request::PAD + 32].try_into().unwrap())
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
impl Committer for FakeCommitter {
    /// As the program's `Commit` (`sol/program/src/process.rs`): an open request before its
    /// deadline that lists the seat unstruck (`STRUCK`) and lets this submitter commit; a
    /// statement under an engine the request allows (`ENGINE`); the seat live; a deferred
    /// statement (kind 2) whose context is this chain's program and genesis, the request, the
    /// submitter and the seat; a pad that opens its pad commitment; records hashing to `R`; the
    /// slot strictly before the commit-by slot beside the endorsement, which is at most the
    /// deadline (`LATE`); the seat's key not expiring before the release end of that slot
    /// (`SEAT_EXPIRED`); the seat's endorsement over this instance, the seat, the statement, `R`,
    /// the lock and the commit-by slot, for the request's instance and attempt, under its current
    /// key on an unused leaf, which is then marked. The first such commitment wins; any later one is
    /// refused and moves nothing.
    fn commit(&self, s: &Submission<'_>) -> Result<()> {
        use pqtlsn_sol_wire::account::seat as st;
        use pqtlsn_wire::Keccak;
        let refused = |why| Err(MpcError::Refused(why));
        let chain = &self.chain;
        let statement = pqtlsn_wire::statement::Statement::from_bytes(s.statement).map_err(|_| MpcError::Malformed("statement"))?;
        let Some(data) = chain.account(&s.request)? else { return refused("no such request") };
        let Some(reg) = Registration::read(&data).filter(|r| r.state == request::OPEN) else {
            return refused("the program refused the commitment: the request is not open");
        };
        let slot = chain.slot()?;
        if slot >= reg.deadline_slot {
            return refused("the program refused the commitment: DEADLINE");
        }
        if !request::lists(&data, &s.seat) || !request::may_commit(&data, &self.submitter, slot) {
            return refused("the program refused the commitment: seat not listed or submitter not allowed");
        }
        if request::struck(&data, &s.seat) {
            return refused("the program refused the commitment: STRUCK");
        }
        let pqtlsn_wire::statement::Statement::Shared(shared) = &statement else { return refused("the program refused the statement's kind") };
        if reg.engines == request::ENGINES_AUTHENTICATED_ONLY && shared.engine != pqtlsn_wire::statement::ENGINE_AUTHENTICATED {
            return refused("the program refused the commitment: ENGINE");
        }
        if slot > seat_expiry(&**chain, &s.seat)? {
            return refused("the program refused the commitment: SEAT_EXPIRED");
        }
        if statement.core().context != session_context(&chain.cluster, &s.request, &self.submitter, &s.seat) {
            return refused("the program refused the statement's context");
        }
        // A public request's pad opens the pad commitment; a sealed one's statement is sealed and
        // its box is stored unread.
        let (pad, sealed) = match (&s.opening, reg.answer) {
            (crate::commit::Opening::Posted { pad, salt }, request::ANSWER_PUBLIC) => {
                if statement.pad_commit() != Some(pqtlsn_mpc::quorum::pad_commitment(pad, salt)) {
                    return refused("the program refused the pad");
                }
                (*pad, None)
            }
            (crate::commit::Opening::Sealed { sealed_pad }, request::ANSWER_SEALED) => {
                let Some(masked_commit) = statement.masked_commit() else { return refused("the program refused the statement: POLICY") };
                ([0; 32], Some((masked_commit, *sealed_pad)))
            }
            _ => return refused("the program refused the commitment: POLICY"),
        };
        let resp = pqtlsn_wire::records::buffer_commitment(&pqtlsn_crypto::keccak::Keccak256, &[&s.records.concat()]);
        if resp != s.endorsed.resp_commit {
            return refused("the program refused the commitment: RESPONSE");
        }
        let parts = pqtlsn_sol_wire::release::endorsement_parts(s.endorsement).ok_or(MpcError::Malformed("endorsement"))?;
        if slot >= parts.commit_by || parts.commit_by > reg.deadline_slot {
            return refused("the program refused the commitment: LATE");
        }
        if seat_expiry(&**chain, &s.seat)? < request::release_end(parts.commit_by) {
            return refused("the program refused the commitment: SEAT_EXPIRED");
        }
        // What the program rebuilds: from the request, the instruction and the buffer, not from
        // what the prover says it endorsed.
        let e = Endorsement {
            program_id: chain.cluster.program_id,
            request: s.request,
            instance: reg.instance,
            attempt: reg.attempt,
            seat: s.seat,
            statement_digest: pqtlsn_crypto::keccak::Keccak256.hash(s.statement),
            resp_commit: resp,
            lock: *parts.lock,
            commit_by: parts.commit_by,
        };
        let leaf = check_endorsement(&**chain, &e, &parts).map_err(|_| MpcError::Refused("the program refused the seat's endorsement"))?;
        if !chain.post_commitment_under(&e, shared.engine, &self.submitter, s.records.len() as u32, &pad) {
            return refused("the program refused the commitment");
        }
        if let Some((masked_commit, sealed_pad)) = sealed {
            chain.post_sealed(&s.request, &masked_commit, &sealed_pad);
        }
        if !*chain.never_finalize.lock().unwrap() {
            chain.edit(&s.seat, |b| b[st::LEAVES + leaf as usize / 8] |= 1 << (leaf % 8));
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "test-chain"))]
/// The fake chain takes a release as the program's `Release` would, once, while the request is
/// committed and the slot not past the release end of its commit-by slot, from the serving seat
/// while its key has not expired: the token that opens the stored lock; the request is then
/// released. (It does not check the masked secret against the secret's commitment, which it does
/// not hold.)
impl Releaser for FakeChain {
    fn release(&self, request: &[u8; 32], masked: &[u8; 32], token: &[u8; 32]) -> Result<()> {
        let slot = *self.slot.lock().unwrap();
        let reg = self.account(request)?.as_deref().and_then(Registration::read).ok_or(MpcError::Refused("no such request"))?;
        if reg.state != request::COMMITTED
            || slot > request::release_end(reg.commit_by)
            || slot > seat_expiry(self, &reg.seat)?
            || pqtlsn_sol_wire::release::lock(&pqtlsn_crypto::keccak::Keccak256, token) != reg.release_lock
        {
            return Err(MpcError::Refused("the program refused the release"));
        }
        // A sealed request: the masked secret must open its commitment, and that concludes it.
        let mut accounts = self.accounts.lock().unwrap();
        let b = accounts.get_mut(request).expect("read above");
        if reg.answer == request::ANSWER_SEALED {
            let masked_commit: [u8; 32] = b[request::MASKED_COMMIT..request::MASKED_COMMIT + 32].try_into().expect("32 bytes");
            if !pqtlsn_sol_wire::release::opens_masked(&pqtlsn_crypto::keccak::Keccak256, masked, &masked_commit) {
                return Err(MpcError::Refused("the program refused the release: SATS"));
            }
            b[request::MASKED..request::MASKED + 32].copy_from_slice(masked);
            b[request::STATE] = request::SEALED;
        } else {
            b[request::STATE] = request::RELEASED;
        }
        drop(accounts);
        self.releases.lock().unwrap().push((*request, *masked, *token));
        Ok(())
    }
}

/// One JSON-RPC endpoint a seat reads: plain HTTP to a loopback address (a validator on the seat's
/// own host), or HTTPS (`https://host[:port][/path]`) through pqtlsn's own TLS 1.3 client
/// ([`pqtlsn_mpc::plain::Connection`]: `X25519MLKEM768`, `TLS_CHACHA20_POLY1305_SHA256`, the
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
        // Its host and path go into each request's head.
        if s.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(bad);
        }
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
    ///
    /// The connection stays open for the next call to the endpoint (HTTP/1.1 on the same TCP
    /// connection and, for HTTPS, the same TLS session): up to [`KEPT_PER_ENDPOINT`] idle ones, none
    /// used once idle for [`KEPT_IDLE`], after its server's `Connection: close`, or once its server
    /// closed it. Calls at once each take their own.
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
        let request = self.request(body);
        let (mut conn, reused) = match kept_take(self) {
            Some(c) => (c, true),
            None => (Conn::open(self)?, false),
        };
        let reply = match conn.exchange(&request) {
            Ok(r) => r,
            // A kept connection that its server closed or dropped while it sat idle, or as the
            // request reached it, fails before any byte of an answer. The request is then sent
            // once more on a fresh connection. Every request made here may be: a read is
            // idempotent, and a `sendTransaction` sent again is the same signed transaction, one
            // signature, which lands at most once.
            Err(Failure::Unanswered(_)) if reused => {
                conn = Conn::open(self)?;
                conn.exchange(&request).map_err(Failure::error)?
            }
            Err(f) => return Err(f.error()),
        };
        if reply.keep {
            kept_put(self, conn);
        }
        let head = reply.head;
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
        String::from_utf8(reply.body).map(Answer::Body).map_err(|_| MpcError::Malformed("validator RPC response"))
    }

    /// The HTTP/1.1 request of one call: `body` posted to the endpoint's path. It asks nothing of
    /// the connection, which HTTP/1.1 keeps open after the answer unless the server closes it.
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    fn request(&self, body: &str) -> Vec<u8> {
        let (host, path) = match self {
            Self::Loopback(addr) => (addr.as_str(), "/"),
            Self::Https { host, path, .. } => (host.as_str(), path.as_str()),
        };
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pqtlsn/0.1\r\nAccept: */*\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }
}

/// What one HTTP exchange with an RPC endpoint gave: the body of a 200, or a 429 with its
/// `Retry-After` in seconds.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
enum Answer {
    Body(String),
    TooMany(Option<u64>),
}

/// How long an RPC connection may sit idle and still carry the next call: under the 5 s after
/// which Node's and Apache's HTTP servers close an idle kept connection, the shortest of the
/// common defaults (nginx keeps one 75 s). A server that closes sooner is seen to have closed
/// before the connection is used again, or the request it drops unanswered is sent again on a
/// fresh connection ([`Endpoint::call`]).
pub const KEPT_IDLE: Duration = Duration::from_secs(4);

/// The idle connections kept per endpoint: as many as a seat's calls at once (its release
/// threads and its committer's sender). Calls beyond them open their own connections, which
/// close after use when the set is full.
pub const KEPT_PER_ENDPOINT: usize = 4;

/// Waiting for the server's next byte of an answer (and for a handshake's).
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
const RPC_READ_TIMEOUT: Duration = Duration::from_secs(20);

/// Every endpoint's idle connections, with when each went idle; the process's calls to one
/// endpoint share them, whichever [`RpcChain`] makes them. The lock is held to take or return
/// one, never during a call.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[allow(clippy::type_complexity)]
static KEPT: Mutex<Vec<(Endpoint, Vec<(Conn, Instant)>)>> = Mutex::new(Vec::new());

/// The most recently idle connection to `e` that is still open, younger than [`KEPT_IDLE`], with
/// nothing unread from its server; older or closed ones are dropped.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn kept_take(e: &Endpoint) -> Option<Conn> {
    loop {
        let (mut conn, since) = {
            let mut kept = KEPT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            kept.iter_mut().find(|(k, _)| k == e)?.1.pop()?
        };
        if since.elapsed() < KEPT_IDLE && conn.quiet() {
            return Some(conn);
        }
    }
}

/// `conn` back among `e`'s idle connections, or closed if [`KEPT_PER_ENDPOINT`] are there.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn kept_put(e: &Endpoint, conn: Conn) {
    let mut kept = KEPT.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let i = match kept.iter().position(|(k, _)| k == e) {
        Some(i) => i,
        None => {
            kept.push((e.clone(), Vec::new()));
            kept.len() - 1
        }
    };
    if kept[i].1.len() < KEPT_PER_ENDPOINT {
        kept[i].1.push((conn, Instant::now()));
    }
}

/// One connection to an RPC endpoint: plain TCP to a loopback validator, or pqtlsn's TLS 1.3.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) enum Conn {
    Plain(std::net::TcpStream),
    Tls(Box<pqtlsn_mpc::plain::Connection>),
}

/// What a read on a [`Conn`] gave.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub(crate) enum Got {
    Bytes(Vec<u8>),
    /// A TLS record that carried no answer bytes (a `NewSessionTicket`, a `KeyUpdate`).
    Control,
    /// The end of the stream; `whole`: an answer delimited by the end may end here (the TLS
    /// stream ended with the server's `close_notify`, or a plain TCP stream ended).
    End {
        whole: bool,
    },
}

/// The answer to one request.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
struct Reply {
    /// The status line and header fields.
    head: String,
    /// The body as its framing delimits it (chunks decoded).
    body: Vec<u8>,
    /// Whether the connection may carry the next request.
    keep: bool,
}

/// Why an exchange failed.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
enum Failure {
    /// Before any byte of an answer arrived: the request may not have reached the server.
    Unanswered(MpcError),
    /// Partway through the answer.
    Cut(MpcError),
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Failure {
    fn error(self) -> MpcError {
        match self {
            Self::Unanswered(e) | Self::Cut(e) => e,
        }
    }
}

/// How an answer's body ends, from its head.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[derive(Clone, Copy, Debug)]
enum Length {
    Exact(usize),
    Chunked,
    /// Neither: the body runs to the end of the connection.
    ToEnd,
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl Conn {
    pub(crate) fn open(e: &Endpoint) -> Result<Self> {
        let io = |_| MpcError::Protocol("validator RPC");
        let stream = match e {
            Endpoint::Loopback(addr) => std::net::TcpStream::connect(addr.as_str()),
            Endpoint::Https { host, port, .. } => std::net::TcpStream::connect((host.as_str(), *port)),
        }
        .map_err(io)?;
        stream.set_read_timeout(Some(RPC_READ_TIMEOUT)).map_err(io)?;
        stream.set_nodelay(true).map_err(io)?;
        match e {
            Endpoint::Loopback(_) => Ok(Self::Plain(stream)),
            Endpoint::Https { host, roots, .. } => {
                use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
                // The certificate's validity is judged by this machine's clock. In a TD that clock
                // is the host's; an attested seat bounds it by chain time ([`RpcChain::chain_time`]).
                let mut policy = pqtlsn_tls::flight::FlightPolicy::web(host.as_str(), pqtlsn_mpc::quorum::unix_now());
                policy.roots = roots.clone();
                let tls = pqtlsn_mpc::plain::Connection::open(stream, NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, &policy)?;
                Ok(Self::Tls(Box::new(tls)))
            }
        }
    }

    pub(crate) fn socket(&self) -> &std::net::TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(t) => t.stream(),
        }
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) -> Result<()> {
        use std::io::Write;
        match self {
            Self::Plain(s) => s.write_all(bytes).map_err(|_| MpcError::Protocol("validator RPC")),
            Self::Tls(t) => t.write(bytes),
        }
    }

    pub(crate) fn read(&mut self) -> Result<Got> {
        use pqtlsn_mpc::plain::Received;
        use std::io::Read;
        match self {
            Self::Plain(s) => {
                let mut b = vec![0; 1 << 14];
                let n = s.read(&mut b).map_err(|_| MpcError::Protocol("validator RPC"))?;
                b.truncate(n);
                Ok(if n == 0 { Got::End { whole: true } } else { Got::Bytes(b) })
            }
            Self::Tls(t) => Ok(match t.read()? {
                Received::Data(d) => Got::Bytes(d),
                Received::Control => Got::Control,
                Received::End { notify } => Got::End { whole: notify },
            }),
        }
    }

    /// Whether the connection is open with nothing unread: its server has not closed it nor sent
    /// anything since the last answer, but for TLS records that carry no data (a late
    /// `NewSessionTicket`), which are taken here.
    fn quiet(&mut self) -> bool {
        loop {
            let mut b = [0u8; 1];
            let s = self.socket();
            if s.set_nonblocking(true).is_err() {
                return false;
            }
            let peeked = s.peek(&mut b);
            if s.set_nonblocking(false).is_err() {
                return false;
            }
            match peeked {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return true,
                Ok(n) if n > 0 && matches!(self, Self::Tls(_)) => {
                    // A record that is not all here soon is not a quiet connection's.
                    let s = self.socket();
                    if s.set_read_timeout(Some(Duration::from_millis(200))).is_err() {
                        return false;
                    }
                    let control = matches!(self.read(), Ok(Got::Control));
                    if !control || self.socket().set_read_timeout(Some(RPC_READ_TIMEOUT)).is_err() {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }

    /// `request` sent, and its answer read as its head frames it (`Content-Length`, chunks, or
    /// to the end of the stream), bounded by [`MAX_RPC_HEAD`] and [`MAX_RPC_BODY`].
    fn exchange(&mut self, request: &[u8]) -> std::result::Result<Reply, Failure> {
        self.write(request).map_err(Failure::Unanswered)?;
        let mut buf = Vec::new();
        // The head's length, how the body ends, and whether the connection may be kept.
        let mut framed: Option<(usize, Length, bool)> = None;
        loop {
            let got = self.read().map_err(|e| if buf.is_empty() { Failure::Unanswered(e) } else { Failure::Cut(e) })?;
            let ended = match got {
                Got::Bytes(b) => {
                    let max_len = match framed {
                        Some((head, _, _)) => head + MAX_RPC_BODY,
                        None => MAX_RPC_HEAD + MAX_RPC_BODY,
                    };
                    if buf.len().saturating_add(b.len()) > max_len {
                        return Err(Failure::Cut(MpcError::Malformed("validator RPC response too large")));
                    }
                    buf.extend_from_slice(&b);
                    None
                }
                Got::Control => continue,
                Got::End { whole } => Some(whole),
            };
            if buf.is_empty() {
                if ended.is_some() {
                    return Err(Failure::Unanswered(MpcError::Protocol("validator RPC")));
                }
                continue;
            }
            if framed.is_none() {
                framed = frame(&buf).map_err(Failure::Cut)?;
                if let Some((head, _, _)) = framed {
                    if buf.len() > head + MAX_RPC_BODY {
                        return Err(Failure::Cut(MpcError::Malformed("validator RPC response too large")));
                    }
                }
            }
            let done = match (framed, ended) {
                (Some((head, Length::Exact(n), _)), _) => buf.len() >= head + n,
                // The last chunk and the empty trailer end with an empty line.
                (Some((_, Length::Chunked, _)), _) => {
                    buf.ends_with(b"\r\n\r\n") && pqtlsn_tls::http::completeness(&buf, "POST").ok() == Some(pqtlsn_tls::http::Completeness::Complete)
                }
                (Some((_, Length::ToEnd, _)), Some(whole)) => whole,
                _ => false,
            };
            if done {
                let (head, length, keep) = framed.expect("framed");
                let body = pqtlsn_tls::http::body(&buf, "POST").ok().flatten().ok_or(Failure::Cut(MpcError::Malformed("validator RPC response")))?;
                let head = String::from_utf8_lossy(&buf[..head - 4]).into_owned();
                return Ok(Reply { head, body, keep: keep && ended.is_none() && !matches!(length, Length::ToEnd) });
            }
            if ended.is_some() {
                return Err(Failure::Cut(MpcError::Malformed("validator RPC response cut short")));
            }
        }
    }
}

/// Maximum bytes of an RPC HTTP response head (status line, headers, and terminating `\r\n\r\n`).
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
const MAX_RPC_HEAD: usize = 16 * 1024;

/// Maximum bytes of an RPC HTTP response body (including wire framing overhead for chunked bodies).
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
const MAX_RPC_BODY: usize = 8 * 1024 * 1024;

/// The head of an answer, once `buf` holds all of it: its length, how its body ends, and whether
/// its connection may carry another request (HTTP/1.1 without `Connection: close`). Refuses heads
/// over [`MAX_RPC_HEAD`] or `Content-Length` over [`MAX_RPC_BODY`].
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn frame(buf: &[u8]) -> Result<Option<(usize, Length, bool)>> {
    let head_cap = buf.len().min(MAX_RPC_HEAD);
    let Some(end) = buf[..head_cap].windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() >= MAX_RPC_HEAD {
            return Err(MpcError::Malformed("validator RPC response head too large"));
        }
        return Ok(None);
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| MpcError::Malformed("validator RPC response"))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let code: u16 = status.split(' ').nth(1).and_then(|c| c.parse().ok()).ok_or(MpcError::Malformed("validator RPC response"))?;
    if (100..200).contains(&code) {
        return Err(MpcError::Malformed("validator RPC interim response"));
    }
    let mut keep = status.starts_with("HTTP/1.1 ");
    let (mut length, mut chunked) = (None, false);
    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-length") {
            let n = v.parse::<usize>().map_err(|_| MpcError::Malformed("validator RPC Content-Length"))?;
            if n > MAX_RPC_BODY {
                return Err(MpcError::Malformed("validator RPC response too large"));
            }
            length = Some(n);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            chunked |= v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked"));
        } else if k.eq_ignore_ascii_case("connection") && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")) {
            keep = false;
        }
    }
    let length = match (chunked, length) {
        (true, _) => Length::Chunked,
        (false, _) if code == 204 || code == 304 => Length::Exact(0),
        (false, Some(n)) => Length::Exact(n),
        (false, None) => Length::ToEnd,
    };
    Ok(Some((end + 4, length, keep)))
}

/// A [`ChainView`] over validators' JSON-RPC (`getAccountInfo` and `getSlot` at `finalized`): the
/// distinct [`Endpoint`]s the seat's operator chooses, every account read requiring at least
/// `min_agree` endpoints (all of them by default) to answer and agree. Its [`Commitment`] is a
/// client's: what [`Self::call`]ers and the sender ([`crate::soltx`]) wait for, never what the
/// view reads. Account addresses are base58, account data base64, both decoded here.
pub struct RpcChain {
    pub cluster: Cluster,
    endpoints: Vec<Endpoint>,
    /// Least number of endpoints that must answer and agree on a read (default: `endpoints.len()`).
    min_agree: usize,
    commitment: Commitment,
    /// Per endpoint: set once it answered that its cluster's genesis hash is [`Cluster::genesis`].
    on_cluster: Vec<OnceLock<()>>,
    /// The highest finalized slot [`ChainView::slot`] gave. An account is taken only from a root at
    /// or past it, so an account read after a slot read holds every commitment that slot
    /// finalized, whichever endpoints answered either.
    seen: AtomicU64,
}

/// Why a read fails when an endpoint serves another cluster than the configured one: the
/// operator's to fix, never skipped as an outage is.
const ANOTHER_CLUSTER: &str = "an RPC endpoint serves another cluster (its genesis hash is not the one configured)";

/// Why an endpoint's account answer is not taken: its root is older than a slot the view gave.
const BEHIND: &str = "an RPC endpoint's finalized root is behind a slot the view already read";

/// The widest spread of the endpoints' Clock readings [`RpcChain::chain_time`] accepts, in seconds.
pub const CHAIN_TIME_SPREAD: i64 = 10;

/// `SysvarC1ock11111111111111111111111111111111`, and the owner of every sysvar.
const CLOCK_SYSVAR: [u8; 32] =
    [6, 167, 213, 23, 24, 199, 116, 201, 40, 86, 99, 152, 105, 29, 94, 182, 139, 94, 184, 163, 155, 75, 109, 92, 115, 85, 91, 33, 0, 0, 0, 0];
const SYSVAR_OWNER: [u8; 32] =
    [6, 167, 213, 23, 24, 117, 247, 41, 199, 61, 147, 64, 143, 33, 97, 32, 6, 126, 216, 140, 118, 224, 140, 40, 127, 193, 148, 96, 0, 0, 0, 0];

/// Rounds an [`RpcChain`] read is retried while fewer than `min_agree` endpoints answer or
/// answering endpoints disagree (they may be a slot or two apart at finalized commitment), 400 ms
/// apart.
pub const AGREE_TRIES: usize = 6;

impl RpcChain {
    /// Endpoints ([`Endpoint::parse`]) on distinct hosts, at least one: two paths or ports of one
    /// host, or `127.0.0.1` and `localhost`, are one source. (Two names of one machine are not
    /// detected; the operator names independent providers.) By default every configured endpoint
    /// must answer and agree (`min_agree == endpoints.len()`), so packet drops or outages against
    /// `N - 1` endpoints never downgrade multi-RPC agreement to `1-of-N`. Before an endpoint's
    /// first read it must show that its cluster is the one `cluster.genesis` names.
    pub fn new(cluster: Cluster, endpoints: &[&str], commitment: Commitment) -> Result<Self> {
        let endpoints = endpoints.iter().map(|e| Endpoint::parse(e.trim())).collect::<Result<Vec<_>>>()?;
        if endpoints.is_empty() || (1..endpoints.len()).any(|i| endpoints[..i].iter().any(|e| e.host() == endpoints[i].host())) {
            return Err(MpcError::Refused("a seat reads the chain from RPC endpoints on distinct hosts"));
        }
        Ok(Self::of(cluster, endpoints, commitment))
    }

    fn of(cluster: Cluster, endpoints: Vec<Endpoint>, commitment: Commitment) -> Self {
        let min_agree = endpoints.len();
        let on_cluster = endpoints.iter().map(|_| OnceLock::new()).collect();
        Self { cluster, endpoints, min_agree, commitment, on_cluster, seen: AtomicU64::new(0) }
    }

    /// `read` across every endpoint, each once it showed (at its first read) that it serves this
    /// view's cluster: fails with [`ANOTHER_CLUSTER`] if any endpoint serves another cluster, and
    /// fails with the last error unless at least `self.min_agree` endpoints succeed.
    fn answers<T>(&self, read: impl Fn(&Endpoint) -> Result<T>) -> Result<Vec<T>> {
        let mut got = Vec::new();
        let mut last = MpcError::Protocol("no RPC endpoint");
        for (e, checked) in self.endpoints.iter().zip(&self.on_cluster) {
            let on_cluster = || {
                if checked.get().is_none() {
                    if e.genesis_hash()? != self.cluster.genesis {
                        return Err(MpcError::Refused(ANOTHER_CLUSTER));
                    }
                    let _ = checked.set(());
                }
                Ok(())
            };
            match on_cluster().and_then(|()| read(e)) {
                Ok(v) => got.push(v),
                Err(err) if err == MpcError::Refused(ANOTHER_CLUSTER) => return Err(err),
                Err(err) => last = err,
            }
        }
        if got.len() < self.min_agree {
            return Err(last);
        }
        Ok(got)
    }

    #[must_use]
    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    /// The least number of endpoints that must answer and agree on a read (default: all of them).
    #[must_use]
    pub const fn min_agree(&self) -> usize {
        self.min_agree
    }

    /// Require at least `min_agree` endpoints (`1..=endpoints.len()`) to answer and agree on every
    /// read; the default is `endpoints.len()` (every configured endpoint).
    pub fn with_min_agree(mut self, min_agree: usize) -> Result<Self> {
        if min_agree == 0 || min_agree > self.endpoints.len() {
            return Err(MpcError::Refused("min_agree must be between 1 and the number of RPC endpoints"));
        }
        self.min_agree = min_agree;
        Ok(self)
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
    /// estimate) at the view's commitment, read from at least `min_agree` endpoints: the earliest
    /// of their answers, refused if they are more than [`CHAIN_TIME_SPREAD`] seconds apart
    /// (endpoints a slot or two apart differ by a second or so; a further spread is a lying
    /// endpoint). What a TD uses to bound the clock its host gives it.
    pub fn chain_time(&self) -> Result<i64> {
        let t = self.answers(|e| {
            let d = e.owned_by(&CLOCK_SYSVAR, &SYSVAR_OWNER, self.commitment)?.1.ok_or(MpcError::Malformed("no Clock sysvar"))?;
            d.get(32..40).map(|b| i64::from_le_bytes(b.try_into().expect("8 bytes"))).ok_or(MpcError::Malformed("the Clock sysvar"))
        })?;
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
        let d = self.answers(|e| e.owned_by(&pqtlsn_sol_wire::attest::SLOT_HASHES, &SYSVAR_OWNER, self.commitment))?.swap_remove(0).1;
        d.as_deref().and_then(pqtlsn_sol_wire::attest::newest_slot_hash).ok_or(MpcError::Malformed("the SlotHashes sysvar"))
    }

    /// `read` from at least `min_agree` endpoints ([`Self::answers`]) until every answering
    /// endpoint gives the same value. A round with fewer than `min_agree` answers, or where
    /// answering endpoints disagree, is asked again: a read fails only once every round did, with
    /// the last round's error.
    fn agree<T: PartialEq>(&self, read: impl Fn(&Endpoint) -> Result<T>) -> Result<T> {
        let mut last = MpcError::Refused("the RPC endpoints disagree about the chain");
        for round in 0..AGREE_TRIES {
            match self.answers(&read) {
                Ok(mut got) if got.windows(2).all(|w| w[0] == w[1]) => return Ok(got.swap_remove(0)),
                Ok(_) => last = MpcError::Refused("the RPC endpoints disagree about the chain"),
                Err(e) if e == MpcError::Refused(ANOTHER_CLUSTER) => return Err(e),
                Err(e) => last = e,
            }
            if round + 1 < AGREE_TRIES {
                sleep(Duration::from_millis(400));
            }
        }
        Err(last)
    }
}

/// Parse a JSON-RPC 2.0 reply and extract its `"result"` field, rejecting JSON-RPC `"error"`
/// objects before inspecting any result fields.
fn rpc_result(resp: &str) -> Result<serde_json::Value> {
    let mut reply: serde_json::Value = serde_json::from_str(resp).map_err(|_| MpcError::Malformed("validator RPC response"))?;
    if reply.get("error").is_some_and(|e| !e.is_null()) {
        return Err(MpcError::Protocol("validator RPC error"));
    }
    reply.as_object_mut().and_then(|o| o.remove("result")).ok_or(MpcError::Malformed("validator RPC result"))
}

impl Endpoint {
    /// The slot of the root an answer was read at (`result.context.slot`).
    fn root(result: &serde_json::Value) -> Result<u64> {
        result.get("context").and_then(|c| c.get("slot")).and_then(serde_json::Value::as_u64).ok_or(MpcError::Malformed("validator RPC context slot"))
    }

    /// Parse a `getAccountInfo` JSON-RPC reply for an account owned by `owner`.
    fn parse_owned_by(resp: &str, owner: &[u8; 32]) -> Result<(u64, Option<Vec<u8>>)> {
        let result = rpc_result(resp)?;
        let root = Self::root(&result)?;
        let value = result.get("value").ok_or(MpcError::Malformed("validator RPC account"))?;
        if value.is_null() {
            return Ok((root, None));
        }
        let got = value.get("owner").and_then(serde_json::Value::as_str).ok_or(MpcError::Malformed("validator RPC account"))?;
        if got != base58(owner) {
            return Ok((root, None));
        }
        let pair = value.get("data").and_then(serde_json::Value::as_array).ok_or(MpcError::Malformed("validator RPC account data"))?;
        if pair.len() != 2 {
            return Err(MpcError::Malformed("validator RPC account data"));
        }
        let (Some(encoded), Some("base64")) = (pair[0].as_str(), pair[1].as_str()) else {
            return Err(MpcError::Malformed("validator RPC account data"));
        };
        let data = pqtlsn_crypto::base64_decode(encoded.as_bytes()).ok_or(MpcError::Malformed("validator RPC base64"))?;
        Ok((root, Some(data)))
    }

    /// Parse a `getAccountInfo` JSON-RPC reply for the account's owner.
    fn parse_owner_of(resp: &str) -> Result<(u64, Option<[u8; 32]>)> {
        let result = rpc_result(resp)?;
        let root = Self::root(&result)?;
        let value = result.get("value").ok_or(MpcError::Malformed("validator RPC account"))?;
        if value.is_null() {
            return Ok((root, None));
        }
        let got = value.get("owner").and_then(serde_json::Value::as_str).ok_or(MpcError::Malformed("validator RPC account"))?;
        let owner = base58_decode(got).and_then(|v| v.try_into().ok()).ok_or(MpcError::Malformed("validator RPC account owner"))?;
        Ok((root, Some(owner)))
    }

    /// Parse a `getSlot` JSON-RPC reply.
    fn parse_slot(resp: &str) -> Result<u64> {
        rpc_result(resp)?.as_u64().ok_or(MpcError::Malformed("validator RPC slot"))
    }

    /// Parse a `getGenesisHash` JSON-RPC reply.
    fn parse_genesis_hash(resp: &str) -> Result<[u8; 32]> {
        rpc_result(resp)?.as_str().and_then(base58_decode).and_then(|v| v.try_into().ok()).ok_or(MpcError::Malformed("validator RPC genesis hash"))
    }

    /// The root the read was at, and the data of `address` at `commitment` if it exists and
    /// `owner` owns it.
    fn owned_by(&self, address: &[u8; 32], owner: &[u8; 32], commitment: Commitment) -> Result<(u64, Option<Vec<u8>>)> {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["{}",{{"encoding":"base64","commitment":"{}"}}]}}"#,
            base58(address),
            commitment.rpc()
        );
        Self::parse_owned_by(&self.call(&body)?, owner)
    }

    /// The root the read was at, and the owner of the account at `address` if one is there.
    fn owner_of(&self, address: &[u8; 32], commitment: Commitment) -> Result<(u64, Option<[u8; 32]>)> {
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["{}",{{"encoding":"base64","dataSlice":{{"offset":0,"length":0}},"commitment":"{}"}}]}}"#,
            base58(address),
            commitment.rpc()
        );
        Self::parse_owner_of(&self.call(&body)?)
    }

    fn slot(&self, commitment: Commitment) -> Result<u64> {
        let resp = self.call(&format!(r#"{{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[{{"commitment":"{}"}}]}}"#, commitment.rpc()))?;
        Self::parse_slot(&resp)
    }

    fn genesis_hash(&self) -> Result<[u8; 32]> {
        let resp = self.call(r#"{"jsonrpc":"2.0","id":1,"method":"getGenesisHash"}"#)?;
        Self::parse_genesis_hash(&resp)
    }
}

impl RpcChain {
    /// The genesis hash all configured endpoints report (`getGenesisHash`), the same from each,
    /// for an operator that names only the endpoints. A seat that must not trust its RPCs for the
    /// cluster pins it instead.
    pub fn genesis_hash(endpoints: &[&str]) -> Result<[u8; 32]> {
        let view = Self::new(Cluster::default(), endpoints, Commitment::Finalized)?;
        let mut last = MpcError::Protocol("no RPC endpoint");
        for round in 0..AGREE_TRIES {
            let got: Vec<[u8; 32]> = view.endpoints.iter().filter_map(|e| e.genesis_hash().map_err(|err| last = err).ok()).collect();
            if got.len() >= view.min_agree {
                match got.first() {
                    Some(g) if got.iter().all(|x| x == g) => return Ok(*g),
                    Some(_) => last = MpcError::Refused("the RPC endpoints disagree about the chain"),
                    None => {}
                }
            }
            if round + 1 < AGREE_TRIES {
                sleep(Duration::from_millis(400));
            }
        }
        Err(last)
    }
}

impl ChainView for RpcChain {
    fn cluster(&self) -> Cluster {
        self.cluster
    }

    /// The account as at least `min_agree` endpoints (all of them by default) agree it is, each
    /// answer read at a root at or past every slot this view gave ([`RpcChain::seen`]).
    fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let seen = self.seen.load(Ordering::SeqCst);
        self.agree(|e| match e.owned_by(address, &self.cluster.program_id, Commitment::Finalized)? {
            (root, _) if root < seen => Err(MpcError::Protocol(BEHIND)),
            (_, data) => Ok(data),
        })
    }

    fn owner(&self, address: &[u8; 32]) -> Result<Option<[u8; 32]>> {
        let seen = self.seen.load(Ordering::SeqCst);
        self.agree(|e| match e.owner_of(address, Commitment::Finalized)? {
            (root, _) if root < seen => Err(MpcError::Protocol(BEHIND)),
            (_, owner) => Ok(owner),
        })
    }

    /// The lowest finalized slot reported across at least `min_agree` endpoints (all of them by
    /// default).
    fn slot(&self) -> Result<u64> {
        let s = self.answers(|e| e.slot(Commitment::Finalized))?.into_iter().min().ok_or(MpcError::Protocol("no RPC endpoint"))?;
        self.seen.fetch_max(s, Ordering::SeqCst);
        Ok(s)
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

    /// A prover's session for a request runs the release order the request's answer kind takes
    /// (`Registration::configure`, `policy::Answer::release`): deferred for a public answer, sealed
    /// for a sealed one, whatever it started from, and the seat's verdict admits exactly that one.
    /// Before, nothing set it from the request: every prover path ran deferred and a seat refused a
    /// sealed request's session at its hello (`AnswerRelease`).
    #[test]
    fn a_session_for_a_request_runs_the_release_order_its_answer_takes() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::session::{Config, Mode};
        use pqtlsn_wire::table::Release;
        for (answer, release, other) in
            [(request::ANSWER_PUBLIC, Release::Deferred, Release::Sealed), (request::ANSWER_SEALED, Release::Sealed, Release::Deferred)]
        {
            let mut a = vec![0u8; request::HEAD_LEN + request::QUERY_SIZE];
            a[..8].copy_from_slice(&request::MAGIC);
            a[request::N_QUERIES] = 1;
            a[request::MODE] = request::MODE_SELF;
            a[request::ENGINES] = request::ENGINES_ANY;
            a[request::ANSWER] = answer;
            a[request::SUITE] = request::SUITE_CHACHA20_POLY1305;
            a[request::RECIPIENT..request::RECIPIENT + 32].fill(u8::from(answer == request::ANSWER_SEALED) * 9);
            let reg = Registration::read(&a).unwrap();
            for start in [Release::Relayed, Release::Deferred, Release::Sealed] {
                let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
                cfg.release = start;
                reg.configure(&mut cfg);
                assert_eq!(cfg.release, release, "answer {answer}, from {start:?}");
                assert_eq!(reg.verdict(&cfg), Ok(()), "answer {answer}");
                assert_eq!(reg.verdict(&Config { release: other, ..cfg }).err().map(|(n, _)| n), Some("AnswerRelease"), "answer {answer}");
            }
        }
    }

    /// A request's response check (`request::CHECK`) admits only a session running at least that
    /// check: a seat refuses at its hello, and a prover before its request record, a session whose
    /// commit rule would be weaker than the rule the program faults by. The verdicts are the
    /// table's ([`policy::serve`]); this pins the ones the reviews found missing.
    #[test]
    fn a_checked_request_allows_only_a_session_running_its_check() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::session::{Config, Mode, ResponseCheck};
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        runs_registered(&mut cfg);
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        let reg = |check: u8| {
            let mut a = vec![0u8; request::HEAD_LEN + request::QUERY_SIZE];
            a[..8].copy_from_slice(&request::MAGIC);
            a[request::N_QUERIES] = 1;
            a[request::CHECK] = check;
            a[request::ENGINES] = request::ENGINES_AUTHENTICATED_ONLY;
            a[request::SUITE] = request::SUITE_CHACHA20_POLY1305;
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
            // A refusal names the response check the session does not run.
            assert_eq!(rule(&reg(check), &c), (!ok).then_some("CheckNotRun"));
            // The program opens ChaCha20-Poly1305 and AES-128-GCM and the check reads both: a pool
            // request declaring AES-128-GCM, checked or not, is served under it exactly as one
            // declaring ChaCha20-Poly1305 under that, and a self-proving one too; a session under
            // the suite the request did not declare is refused; AES-256-GCM serves nothing.
            let aes = Config { suite: CipherSuite::Aes128GcmSha256, ..c };
            let mut declared_aes = reg(check);
            declared_aes.suite = request::SUITE_AES_128_GCM;
            assert_eq!(rule(&declared_aes, &aes), rule(&reg(check), &c), "a pool request checked {check} under AES-128-GCM, session {run:?}");
            assert_eq!(declared_aes.allows(&aes), ok);
            assert_eq!(rule(&reg(check), &aes), Some("DeclaredSuite"), "a request declaring ChaCha20-Poly1305, an AES-128-GCM session");
            assert_eq!(rule(&declared_aes, &c), Some("DeclaredSuite"), "and the reverse");
            let mut own = declared_aes;
            own.mode = request::MODE_SELF;
            own.engines = request::ENGINES_ANY;
            assert_eq!(rule(&own, &aes), (!ok).then_some("CheckNotRun"), "a self-proving request under AES-128-GCM");
            let aes256 = Config { suite: CipherSuite::Aes256GcmSha384, response_check: ResponseCheck::Off, ..c };
            assert_eq!(rule(&own, &aes256), Some("DeclaredSuite"), "an AES-256 session can never be committed");
            own.suite = CipherSuite::Aes256GcmSha384.id() as u8;
            assert_eq!(rule(&own, &aes256), Some("ChainSuite"), "nor declared");
        }
        assert_eq!(
            reg(both).refusal(&Config { response_check: ResponseCheck::Tags, ..cfg }),
            Some("the request account demands a response check this session does not run")
        );
        // The notary's prover-held tail serves no request, self-proving or pool, checked or not
        // (`ChainSplit`). Under the check, a split asking the server to update its keys is the
        // notary's refusal first (system-read F5: the server answers under the next secret, the
        // check reads under the first).
        let mut own = reg(request::CHECK_TAGS);
        own.mode = request::MODE_SELF;
        own.engines = request::ENGINES_ANY;
        for (ask_server, refused) in [(false, "ChainSplit"), (true, "CheckAsksServer")] {
            let c =
                Config { response_check: ResponseCheck::Tags, request_split: pqtlsn_mpc::keyupdate::RequestSplit::ProverTail { ask_server }, ..cfg };
            assert_eq!(rule(&own, &c), Some(refused), "ask_server {ask_server}");
            let mut unchecked = own;
            unchecked.check = 0;
            assert_eq!(
                rule(&unchecked, &Config { response_check: ResponseCheck::Off, ..c }),
                Some("ChainSplit"),
                "unchecked, ask_server {ask_server}"
            );
            assert_eq!(
                rule(&reg(0), &Config { response_check: ResponseCheck::Off, ..c }),
                Some("ChainSplit"),
                "a pool request, ask_server {ask_server}"
            );
        }
        // Bytes no axis has: another build's account.
        let mut unknown = reg(0);
        unknown.engines = 9;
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
        let seat = chain.create_seat(owner, pk, 10, 1_000, &link);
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
    /// every account as absent at root 100; their two addresses.
    fn fake_validators(genesis: [u8; 32]) -> [String; 2] {
        core::array::from_fn(|_| validator(genesis, Some(100), Some((100, None))))
    }

    /// A validator on loopback answering `getGenesisHash` with `genesis`, `getSlot` with `slot`, and
    /// every account read at root `account.0` as absent, or as `account.1`'s data owned by the
    /// program `[1; 32]`; a 500 for a read whose answer is `None`. Its address.
    fn validator(genesis: [u8; 32], slot: Option<u64>, account: Option<(u64, Option<&'static [u8]>)>) -> String {
        use std::io::{Read, Write};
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
                    Some(format!(r#"{{"jsonrpc":"2.0","result":"{}","id":1}}"#, base58(&genesis)))
                } else if req.contains("getSlot") {
                    slot.map(|n| format!(r#"{{"jsonrpc":"2.0","result":{n},"id":1}}"#))
                } else {
                    account.map(|(root, data)| match data {
                        None => format!(r#"{{"jsonrpc":"2.0","result":{{"context":{{"slot":{root}}},"value":null}},"id":1}}"#),
                        Some(d) => format!(
                            r#"{{"jsonrpc":"2.0","result":{{"context":{{"slot":{root}}},"value":{{"data":["{}","base64"],"executable":false,"lamports":1,"owner":"{}","rentEpoch":0}}}},"id":1}}"#,
                            pqtlsn_crypto::base64(d),
                            base58(&[1; 32])
                        ),
                    })
                };
                let _ = match body {
                    Some(body) => write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()),
                    None => write!(s, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                };
            }
        });
        addr
    }

    /// Multi-RPC agreement never silently downgrades to `1-of-N`: by default every configured
    /// endpoint must answer and agree (`min_agree == endpoints.len()`). If 2 of 3 endpoints fail,
    /// close, or return 500 while 1 rogue endpoint returns a forged finalized `COMMITTED` account,
    /// `account()`, `owner()`, and `slot()` all return `Err`. An explicit `(t, N)` threshold via
    /// `with_min_agree` still rejects stale roots (`BEHIND`) and any disagreement among answering
    /// endpoints.
    #[test]
    fn multi_rpc_agreement_never_downgrades_to_one_of_n() {
        let g = [3; 32];
        let view = |eps: &[&String]| {
            RpcChain::of(
                Cluster { program_id: [1; 32], genesis: g },
                eps.iter().map(|a| Endpoint::Loopback((*a).clone())).collect(),
                Commitment::Finalized,
            )
        };
        let up1 = validator(g, Some(100), Some((100, None)));
        let up2 = validator(g, Some(100), Some((100, None)));
        let down = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let failing_500 = validator(g, None, None);

        // Build a valid-looking finalized COMMITTED request account served by 1 rogue endpoint.
        let mut forged = vec![0u8; request::HEAD_LEN];
        forged[..8].copy_from_slice(&request::MAGIC);
        forged[request::STATE] = request::COMMITTED;
        forged[request::SEAT..request::SEAT + 32].copy_from_slice(&[9; 32]);
        forged[request::RELEASE_LOCK..request::RELEASE_LOCK + 32].copy_from_slice(&[7; 32]);
        forged[request::COMMIT_BY..request::COMMIT_BY + 8].copy_from_slice(&500u64.to_le_bytes());
        assert!(Registration::read(&forged).is_some_and(|r| r.committed()));
        let forged_static: &'static [u8] = Box::leak(forged.clone().into_boxed_slice());
        let rogue = validator(g, Some(100), Some((100, Some(forged_static))));

        // Control: the rogue endpoint alone produces a valid COMMITTED account (what 1-of-3 would
        // have accepted before the fix).
        let solo = view(&[&rogue]);
        assert_eq!(solo.min_agree(), 1);
        assert_eq!(ChainView::account(&solo, &[2; 32]), Ok(Some(forged.clone())));

        // 3-endpoint RpcChain with 2 failing endpoints (connection refused + HTTP 500) and 1 rogue
        // endpoint returning COMMITTED: MUST refuse every read.
        for eps in [[&down, &failing_500, &rogue], [&rogue, &down, &failing_500]] {
            let v = view(&eps);
            assert_eq!(v.min_agree(), 3);
            assert!(ChainView::slot(&v).is_err(), "1-of-3 slot must fail: {eps:?}");
            assert!(ChainView::account(&v, &[2; 32]).is_err(), "1-of-3 COMMITTED account must fail: {eps:?}");
            assert!(ChainView::owner(&v, &[2; 32]).is_err(), "1-of-3 owner must fail: {eps:?}");
        }

        // 2-endpoint default (2-of-2): one endpoint down or behind refuses the read.
        for eps in [[&up1, &down], [&down, &up1]] {
            let v = view(&eps);
            assert!(ChainView::slot(&v).is_err(), "{eps:?}");
            assert!(ChainView::account(&v, &[2; 32]).is_err(), "{eps:?}");
            assert!(ChainView::owner(&v, &[2; 32]).is_err(), "{eps:?}");
        }
        let behind = validator(g, None, Some((90, Some(b"an account"))));
        let v = view(&[&up1, &behind]);
        assert!(ChainView::slot(&v).is_err(), "2-of-2 refuses when one endpoint fails slot");
        assert!(ChainView::account(&v, &[2; 32]).is_err(), "2-of-2 refuses disagreement");

        // Explicit 2-of-3 threshold: 2 agreeing endpoints tolerate 1 down or behind, while 1-of-3
        // still fails and a stale root behind `seen` is never taken.
        let v23_down = view(&[&up1, &up2, &down]).with_min_agree(2).unwrap();
        assert_eq!(ChainView::slot(&v23_down), Ok(100));
        assert_eq!(ChainView::account(&v23_down, &[2; 32]), Ok(None));
        let v23_behind = view(&[&up1, &up2, &behind]).with_min_agree(2).unwrap();
        assert_eq!(ChainView::slot(&v23_behind), Ok(100));
        assert_eq!(ChainView::account(&v23_behind, &[2; 32]), Ok(None), "the answer behind the slot is not taken");
        let v23_one_survivor = view(&[&rogue, &down, &failing_500]).with_min_agree(2).unwrap();
        assert!(ChainView::account(&v23_one_survivor, &[2; 32]).is_err(), "1-of-3 still fails under min_agree=2");

        // Invalid thresholds are refused.
        assert!(view(&[&up1, &up2]).with_min_agree(0).is_err());
        assert!(view(&[&up1, &up2]).with_min_agree(3).is_err());

        // Both at or past the slot, and disagreeing: refused.
        let other = validator(g, Some(100), Some((100, Some(b"an account"))));
        let v = view(&[&up1, &other]);
        assert_eq!(ChainView::slot(&v), Ok(100));
        assert_eq!(ChainView::account(&v, &[2; 32]), Err(MpcError::Refused("the RPC endpoints disagree about the chain")));
        // Alone, its answer is the view's.
        assert_eq!(ChainView::account(&view(&[&other]), &[2; 32]), Ok(Some(b"an account".to_vec())));
        // Nothing answering is an error, not an empty view.
        assert!(ChainView::slot(&view(&[&down])).is_err() && ChainView::account(&view(&[&down]), &[2; 32]).is_err());
    }

    /// `frame()` and `Conn::exchange()` bound HTTP response heads (`MAX_RPC_HEAD`) and
    /// bodies (`MAX_RPC_BODY`) across `Content-Length`, chunked transfer encoding, and endless
    /// headers so a streaming rogue RPC cannot OOM a swapless TDX guest.
    #[test]
    fn rpc_http_responses_are_bounded_against_oom() {
        use std::io::{Read, Write};
        // Direct framing boundary checks.
        let ok_cl = format!("HTTP/1.1 200 OK\r\nContent-Length: {MAX_RPC_BODY}\r\n\r\n");
        assert!(frame(ok_cl.as_bytes()).unwrap().is_some());
        let too_big_cl = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", MAX_RPC_BODY + 1);
        assert_eq!(frame(too_big_cl.as_bytes()).unwrap_err(), MpcError::Malformed("validator RPC response too large"));
        let max_usize_cl = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", usize::MAX);
        assert_eq!(frame(max_usize_cl.as_bytes()).unwrap_err(), MpcError::Malformed("validator RPC response too large"));
        let exact_head = {
            let prefix = b"HTTP/1.1 200 OK\r\nX-Pad: ";
            let mut h = prefix.to_vec();
            h.resize(MAX_RPC_HEAD - 4, b'a');
            h.extend_from_slice(b"\r\n\r\n");
            h
        };
        assert_eq!(exact_head.len(), MAX_RPC_HEAD);
        assert!(frame(&exact_head).unwrap().is_some());
        let endless_head = vec![b'a'; MAX_RPC_HEAD];
        assert_eq!(frame(&endless_head).unwrap_err(), MpcError::Malformed("validator RPC response head too large"));

        // Live loopback checks: oversized Content-Length, oversized chunked body, and endless head.
        let serve_once = |write_resp: Box<dyn FnOnce(&mut std::net::TcpStream) + Send>| -> Result<String> {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap().to_string();
            let h = std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut req = [0u8; 4096];
                let _ = s.read(&mut req);
                write_resp(&mut s);
            });
            let res = Endpoint::parse(&addr).unwrap().call(r#"{"jsonrpc":"2.0","id":1,"method":"getSlot"}"#);
            let _ = h.join();
            res
        };

        // 1. Oversized Content-Length rejected immediately without reading body.
        let r = serve_once(Box::new(|s| {
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", MAX_RPC_BODY + 1);
        }));
        assert_eq!(r.unwrap_err(), MpcError::Malformed("validator RPC response too large"));

        // 2. Streaming chunked body exceeding MAX_RPC_BODY rejected before OOM.
        let r = serve_once(Box::new(|s| {
            let _ = write!(s, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
            let chunk_data = vec![b'x'; 64 * 1024];
            let chunk_head = format!("{:x}\r\n", chunk_data.len());
            for _ in 0..=(MAX_RPC_BODY / chunk_data.len() + 2) {
                if s.write_all(chunk_head.as_bytes()).is_err() || s.write_all(&chunk_data).is_err() || s.write_all(b"\r\n").is_err() {
                    break;
                }
            }
        }));
        assert_eq!(r.unwrap_err(), MpcError::Malformed("validator RPC response too large"));

        // 3. Endless header stream exceeding MAX_RPC_HEAD rejected.
        let r = serve_once(Box::new(|s| {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nX-Pad: ");
            let pad = vec![b'a'; MAX_RPC_HEAD + 1024];
            let _ = s.write_all(&pad);
        }));
        assert_eq!(r.unwrap_err(), MpcError::Malformed("validator RPC response head too large"));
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
        let view = |genesis: [u8; 32]| {
            RpcChain::of(
                Cluster { program_id: [1; 32], genesis },
                vec![Endpoint::Loopback(a.clone()), Endpoint::Loopback(b.clone())],
                Commitment::Finalized,
            )
        };
        let ours = view([3; 32]);
        assert_eq!(ours.slot().unwrap(), 100);
        assert_eq!(ours.account(&[2; 32]).unwrap(), None);
        let other = view([4; 32]);
        assert!(other.slot().is_err() && other.account(&[2; 32]).is_err());
    }

    /// A seat's release that the view does not show (confirmed on a dropped fork, or lost) is
    /// posted again, the same bytes, until it does; a release that never lands is not taken for
    /// posted once its window closes, and nothing is posted past it.
    #[test]
    fn a_release_is_posted_again_until_it_is_seen() {
        struct Lossy<'a> {
            chain: &'a FakeChain,
            drop_first: usize,
            posts: Mutex<Vec<[u8; 32]>>,
        }
        impl Releaser for Lossy<'_> {
            fn release(&self, request: &[u8; 32], masked: &[u8; 32], token: &[u8; 32]) -> Result<()> {
                let mut p = self.posts.lock().unwrap();
                p.push(*token);
                if p.len() > self.drop_first {
                    self.chain.release(request, masked, token)
                } else {
                    Ok(())
                }
            }
        }
        let (acct, sub, token) = ([1; 32], [2; 32], [0x70; 32]);
        let lock = pqtlsn_sol_wire::release::lock(&pqtlsn_crypto::keccak::Keccak256, &token);
        // Committed at slot 0 with a commit-by slot of 400: the window ends `RELEASE_WINDOW_SLOTS`
        // after it.
        let e = Endorsement {
            program_id: [0; 32],
            request: acct,
            instance: 0,
            attempt: 0,
            seat: [9; 32],
            statement_digest: [7; 32],
            resp_commit: [4; 32],
            lock,
            commit_by: 400,
        };
        let end = request::release_end(e.commit_by);
        assert_eq!(end, 400 + request::RELEASE_WINDOW_SLOTS);
        let committed = || {
            let chain = FakeChain::default();
            chain.add_seat([9; 32], [8; 32], [5; 40], 10, b"link key");
            chain.register(acct, [3; 32], 1_000, [0; 32]);
            assert!(chain.post_commitment(&e, &sub, 1, &[0; 32]));
            chain
        };
        let chain = committed();
        let fast = Duration::from_millis(1);
        let lossy = Lossy { chain: &chain, drop_first: 2, posts: Mutex::new(Vec::new()) };
        post_until_seen(&chain, &lossy, &acct, (0, 0), &[5; 32], &token, end, fast, Duration::from_millis(5)).unwrap();
        let posts = lossy.posts.lock().unwrap();
        assert_eq!(posts.len(), 3, "posted until the account showed it");
        assert!(posts.iter().all(|p| *p == token), "the same token each time");
        // Another token than the lock's is refused by the program.
        let chain = committed();
        assert!(chain.release(&acct, &[5; 32], &[0x71; 32]).is_err());
        // Never lands: refused once the view's slot is past the release window.
        *chain.slot.lock().unwrap() = end + 1;
        let never = Lossy { chain: &chain, drop_first: usize::MAX, posts: Mutex::new(Vec::new()) };
        assert!(post_until_seen(&chain, &never, &acct, (0, 0), &[5; 32], &token, end, fast, fast).is_err());
        // Review A6: and nothing was posted (the window is checked before the first post).
        assert!(never.posts.lock().unwrap().is_empty(), "no post past the release window");
        // The window's last slot is in it, counted from the commit-by slot.
        *chain.slot.lock().unwrap() = end;
        post_until_seen(&chain, &chain, &acct, (0, 0), &[5; 32], &token, end, fast, fast).unwrap();
        // Another instance at the address (this one settled and closed): nothing is posted.
        let chain = committed();
        *chain.slot.lock().unwrap() = 5;
        chain.register(acct, [3; 32], 1_000, [0; 32]);
        let late = Lossy { chain: &chain, drop_first: 0, posts: Mutex::new(Vec::new()) };
        assert!(post_until_seen(&chain, &late, &acct, (0, 0), &[5; 32], &token, end, fast, fast).is_err());
        assert!(late.posts.lock().unwrap().is_empty(), "no post to another instance");
    }

    #[test]
    fn base58_and_rpc_parsing() {
        // The system program and a known key.
        assert_eq!(base58(&[0; 32]), "11111111111111111111111111111111");
        let token22 = base58_decode("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb").unwrap();
        assert_eq!(token22.len(), 32);
        assert_eq!(base58(&token22), "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");

        // Pretty-printed / whitespace-formatted JSON-RPC replies.
        let owner = [0x11; 32];
        let other_owner = [0x22; 32];
        let genesis = [0x33; 32];
        let pretty_slot = "{\n  \"jsonrpc\" : \"2.0\",\n  \"id\" : 1,\n  \"result\" : 12345\n}";
        assert_eq!(Endpoint::parse_slot(pretty_slot), Ok(12345));

        let pretty_genesis = format!("{{\n  \"jsonrpc\": \"2.0\",\n  \"result\": \"{}\",\n  \"id\": 1\n}}", base58(&genesis));
        assert_eq!(Endpoint::parse_genesis_hash(&pretty_genesis), Ok(genesis));

        let pretty_null =
            "{\n  \"jsonrpc\": \"2.0\",\n  \"result\": {\n    \"context\": { \"slot\" : 77 },\n    \"value\": null\n  },\n  \"id\": 1\n}";
        assert_eq!(Endpoint::parse_owned_by(pretty_null, &owner), Ok((77, None)));
        assert_eq!(Endpoint::parse_owner_of(pretty_null), Ok((77, None)));

        let payload = b"hello world";
        let pretty_account = format!(
            "{{\n  \"jsonrpc\": \"2.0\",\n  \"result\": {{\n    \"context\": {{ \"slot\": 88 }},\n    \"value\": {{\n      \"data\": [ \"{}\", \"base64\" ],\n      \"owner\": \"{}\",\n      \"lamports\": 1\n    }}\n  }},\n  \"id\": 1\n}}",
            pqtlsn_crypto::base64(payload),
            base58(&owner)
        );
        assert_eq!(Endpoint::parse_owned_by(&pretty_account, &owner), Ok((88, Some(payload.to_vec()))));
        assert_eq!(Endpoint::parse_owned_by(&pretty_account, &other_owner), Ok((88, None)));
        assert_eq!(Endpoint::parse_owner_of(&pretty_account), Ok((88, Some(owner))));

        // JSON-RPC error objects are rejected first, even when their message contains substrings
        // like `"value":null` or `"slot":100`.
        let err_reply = r#"{"jsonrpc": "2.0", "error": {"code": -32005, "message": "rate limited \"slot\":100 \"value\":null"}, "id": 1}"#;
        assert_eq!(Endpoint::parse_slot(err_reply), Err(MpcError::Protocol("validator RPC error")));
        assert_eq!(Endpoint::parse_genesis_hash(err_reply), Err(MpcError::Protocol("validator RPC error")));
        assert_eq!(Endpoint::parse_owned_by(err_reply, &owner), Err(MpcError::Protocol("validator RPC error")));
        assert_eq!(Endpoint::parse_owner_of(err_reply), Err(MpcError::Protocol("validator RPC error")));

        // Wrong encoding tag is refused instead of misdecoded.
        let wrong_enc = format!(
            r#"{{"jsonrpc":"2.0","result":{{"context":{{"slot":88}},"value":{{"data":["{}","base58"],"owner":"{}"}}}},"id":1}}"#,
            pqtlsn_crypto::base64(payload),
            base58(&owner)
        );
        assert_eq!(Endpoint::parse_owned_by(&wrong_enc, &owner), Err(MpcError::Malformed("validator RPC account data")));
    }

    /// `Book::endorsed` prunes entries whose `commit_by <= finalized` so long-lived seats do
    /// not accumulate unbounded stale endorsements.
    #[test]
    fn book_endorsed_prunes_expired_entries() {
        let sessions = Sessions::default();
        let req_old = [0x01; 32];
        let req_edge = [0x02; 32];
        let req_live = [0x03; 32];
        let req_new = [0x04; 32];
        let o = |commit_by, lock_byte| Outstanding { at: (10, 0), commit_by, lock: [lock_byte; 32] };
        sessions.reserve(req_old, o(200, 1), 100, false).unwrap();
        sessions.reserve(req_edge, o(300, 2), 100, false).unwrap();
        sessions.reserve(req_live, o(400, 3), 100, false).unwrap();
        assert_eq!(sessions.0.lock().unwrap().endorsed.len(), 3);

        // Reserving at finalized == 300 prunes commit_by <= 300 (req_old and req_edge) while
        // preserving req_live (commit_by == 400).
        sessions.reserve(req_new, o(500, 4), 300, false).unwrap();
        {
            let b = sessions.0.lock().unwrap();
            assert!(!b.endorsed.contains_key(&req_old));
            assert!(!b.endorsed.contains_key(&req_edge));
            assert!(b.endorsed.contains_key(&req_live));
            assert!(b.endorsed.contains_key(&req_new));
            assert_eq!(b.endorsed.len(), 2);
        }

        // Checking `endorsed()` with finalized == 400 also prunes req_live (commit_by == 400).
        assert_eq!(sessions.endorsed(&req_live, (10, 0), Some(400)), None);
        assert_eq!(sessions.endorsed(&req_new, (10, 0), Some(400)), Some(500));
        assert_eq!(sessions.0.lock().unwrap().endorsed.len(), 1);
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

    // ---- A chain seat's hold, as a session drives it (`SeatHold`): the plan's attacks A5, A8,
    // sol-review F1, F2, F7, the attribution build's endorsement, race and admission rules, and
    // round 2's commit-by slot, journal and reads (design note section 11).

    const ACCT: [u8; 32] = [0xac; 32];
    const REQUESTER_SEED: [u8; 32] = [0x0e; 32];
    const SUBMITTER_SEED: [u8; 32] = [0x5b; 32];
    const SEAT: [u8; 32] = [0x5e; 32];
    const OWNER: [u8; 32] = [0xa0; 32];
    const LINK: &[u8] = b"the seat's link key";
    const PAD: [u8; 32] = [0x11; 32];
    const SALT: [u8; 32] = [0x12; 32];
    /// The seat's `SATS_0 xor pad` in these sessions.
    const MASKED: [u8; 32] = [0x22; 32];
    /// The finalized slot the test chains start at (each request's instance), and the deadline.
    const START: u64 = 100;
    const DEADLINE: u64 = 10_000;

    /// `cfg` set to run a request as [`FakeChain::register`] makes it: one request under the
    /// largest limits.
    fn runs_registered(cfg: &mut pqtlsn_mpc::session::Config) {
        cfg.requests = 1;
        cfg.max_response_records = u32::from(request::LARGEST_RECORDS);
        cfg.max_response_bytes = request::MAX_BUFFER;
        cfg.max_response_len = pqtlsn_mpc::session::response_ceiling(u32::from(request::LARGEST_RECORDS), request::MAX_BUFFER);
    }

    fn submitter() -> [u8; 32] {
        solana_address(&SUBMITTER_SEED)
    }

    /// A deferred statement message for request account `request` committed by `submitter` to
    /// seat [`SEAT`], session `sid`, under `engine`, server `a.test`, its pad commitment opened by
    /// [`PAD`] and [`SALT`].
    fn message_for(sid: u8, request: &[u8; 32], submitter: &[u8; 32], engine: pqtlsn_mpc::session::Engine) -> Vec<u8> {
        message_to(sid, request, submitter, &SEAT, engine)
    }

    /// [`message_for`] of a session served by the seat account `seat`.
    fn message_to(sid: u8, request: &[u8; 32], submitter: &[u8; 32], seat: &[u8; 32], engine: pqtlsn_mpc::session::Engine) -> Vec<u8> {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        let st = pqtlsn_mpc::quorum::Statement {
            group: NamedGroup::MlKem1024,
            suite: CipherSuite::ChaCha20Poly1305Sha256,
            time_unix: pqtlsn_mpc::quorum::unix_now(),
            server_name: "a.test".to_string(),
            server_key: [4; 32],
            req_commit: [5; 32],
            sats_commitment: [7; 32],
            cats_commitment: [9; 32],
            seat_keys: [0; 32],
            request_template: [8; 32],
            context: session_context(&Cluster::default(), request, submitter, seat),
            part: pqtlsn_mpc::quorum::Part::Shared {
                hello_hash: vec![1; 32],
                handshake_hash: vec![2; 32],
                server_handshake_traffic_secret: vec![3; 32],
                release: pqtlsn_wire::statement::Release::Deferred { pad_commit: pqtlsn_mpc::quorum::pad_commitment(&PAD, &SALT) },
            },
        };
        pqtlsn_mpc::quorum::signed_message(
            &[sid; 32],
            1,
            1,
            engine,
            pqtlsn_mpc::relay::RequestBinding::Prover,
            pqtlsn_mpc::keyupdate::RequestSplit::Joint,
            &[[9; 32]],
            &st,
        )
    }

    /// [`message_for`] of [`ACCT`] under the authenticated engine, the only one a pool request
    /// allows.
    fn message_by(sid: u8, submitter: &[u8; 32]) -> Vec<u8> {
        message_for(sid, &ACCT, submitter, pqtlsn_mpc::session::Engine::Authenticated)
    }

    fn message(sid: u8) -> Vec<u8> {
        message_by(sid, &submitter())
    }

    /// One application-data record.
    fn records() -> Vec<Vec<u8>> {
        let mut r = vec![23, 3, 3, 0, 17];
        r.resize(5 + 17, 0x5a);
        vec![r]
    }

    fn resp(records: &[Vec<u8>]) -> [u8; 32] {
        pqtlsn_mpc::quorum::deferred_response_commitment(records).unwrap()
    }

    /// A chain at slot [`START`] with the seat at [`SEAT`] (owner [`OWNER`], key `pk`, link key
    /// [`LINK`]) and the open pool request [`ACCT`] by the requester of [`REQUESTER_SEED`],
    /// deadline [`DEADLINE`], listing it; and the seat's rule (no journal).
    fn seat_on_chain(key: Arc<dyn ReleaseKey>) -> (Arc<FakeChain>, ChainSeat) {
        let chain = Arc::new(FakeChain::default());
        *chain.slot.lock().unwrap() = START;
        chain.add_seat(SEAT, OWNER, key.public_key(), key.height(), LINK);
        chain.register(ACCT, solana_address(&REQUESTER_SEED), DEADLINE, [0; 32]);
        let seat = ChainSeat {
            kind: SeatKind::Daemon,
            view: chain.clone(),
            poll: Duration::from_millis(1),
            releaser: chain.clone(),
            journal: None,
            address: SEAT,
            owner: OWNER,
            fees: Floors::NONE,
            release_key: key,
            prover_accounts: None,
            sessions: Sessions::default(),
        };
        (chain, seat)
    }

    fn jorts_seat() -> Arc<crate::release_key::JortsSeat> {
        Arc::new(crate::release_key::JortsSeat::new(crate::jorts::JortsKey::generate([0x33; 32], [1; 20], 10), None).unwrap())
    }

    /// The prover of `seed` for [`ACCT`] at [`SEAT`], committing on `chain` as the program would.
    fn prover(chain: &Arc<FakeChain>, seed: [u8; 32]) -> ChainProver {
        let committer = Arc::new(FakeCommitter { chain: chain.clone(), submitter: solana_address(&seed) });
        ChainProver::new(chain.clone(), committer, seed, ACCT, SEAT)
    }

    /// What the hold signed for message `m` of [`ACCT`], read back from the buffer bytes it handed
    /// the prover, with the records' `R`.
    fn endorsed(chain: &FakeChain, m: &[u8], records: &[Vec<u8>], bytes: &[u8]) -> Endorsement {
        let parts = pqtlsn_sol_wire::release::endorsement_parts(bytes).unwrap();
        Endorsement {
            program_id: chain.cluster.program_id,
            request: ACCT,
            instance: START,
            attempt: 0,
            seat: SEAT,
            statement_digest: statement_digest(m).unwrap(),
            resp_commit: resp(records),
            lock: *parts.lock,
            commit_by: parts.commit_by,
        }
    }

    /// The submission of message `m` of [`ACCT`] with the endorsement bytes `bytes` as a prover at
    /// the cluster's newest slot sends it in the last slots before the commit-by slot, without the
    /// prover's own check that a finalized read leaves it time ([`lands_before`]): the program's
    /// `Commit` ([`FakeCommitter`]) on it.
    fn commit_at_the_tip(chain: &Arc<FakeChain>, m: &[u8], bytes: &[u8]) -> Result<()> {
        let s = Submission {
            request: ACCT,
            seat: SEAT,
            statement: pqtlsn_mpc::quorum::signed_part(m).unwrap().try_into().unwrap(),
            endorsement: bytes.try_into().unwrap(),
            endorsed: endorsed(chain, m, &records(), bytes),
            records: &records(),
            opening: crate::commit::Opening::Posted { pad: PAD, salt: SALT },
        };
        FakeCommitter { chain: chain.clone(), submitter: submitter() }.commit(&s)
    }

    /// The seat endorses the statement it accepted once, with one leaf, for this instance of the
    /// request, the records it holds, a lock of its own and a commit-by slot one commit window past
    /// its finalized slot: the prover's `Commit` takes it; the seat releases with the lock's token
    /// for that commitment and no other, once.
    fn the_hold_endorses_once_and_releases_its_own_commitment(key: Arc<dyn ReleaseKey>, left: &dyn Fn() -> u32) {
        let (chain, seat) = seat_on_chain(key.clone());
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let m = message(1);
        assert!(hold.committed(&m).is_err(), "nothing endorsed yet");
        let endorsement = hold.endorse(&m, &records(), &MASKED).unwrap();
        let e = endorsed(&chain, &m, &records(), &endorsement);
        assert_eq!(e.commit_by, START + commit_window(22), "one commit window for its 22 bytes past the finalized slot");
        let parts = pqtlsn_sol_wire::release::endorsement_parts(&endorsement).unwrap();
        assert_eq!(check_endorsement(&*chain, &e, &parts).unwrap(), 0, "leaf 0, under the seat's key");
        assert_eq!(hold.endorse(&m, &records(), &MASKED).unwrap(), endorsement, "the same statement again: the same bytes");
        assert!(hold.endorse(&message(2), &records(), &MASKED).is_err(), "a second statement");
        assert_eq!(left(), 1024 - 1, "one leaf for the session");
        prover(&chain, SUBMITTER_SEED).commit(&m, &endorsement, &records(), &PAD, Some(&SALT)).unwrap();
        hold.committed(&m).unwrap();
        hold.release(&m, &MASKED).unwrap();
        let posted = chain.releases.lock().unwrap().clone();
        assert_eq!(posted.len(), 1);
        let (req, masked, token) = posted[0];
        assert_eq!((req, masked), (ACCT, MASKED));
        assert_eq!(pqtlsn_sol_wire::release::lock(&pqtlsn_crypto::keccak::Keccak256, &token), e.lock, "the token of the lock it signed");
        assert!(hold.release(&m, &MASKED).is_err(), "a seat releases once per session");
        assert_eq!(left(), 1024 - 1, "the release spends no leaf");
    }

    #[test]
    fn the_hold_endorses_once_and_releases_its_own_commitment_with_its_key_in_process() {
        let key = jorts_seat();
        let k = key.clone();
        the_hold_endorses_once_and_releases_its_own_commitment(key, &move || k.remaining());
    }

    /// The same with the key in the seat's signer process: the hold hands the signer the
    /// endorsement, the submitter and the statement message, which the signer's own policy and
    /// view read; the token never reaches it.
    #[cfg(unix)]
    #[test]
    fn the_hold_endorses_once_and_releases_its_own_commitment_with_its_key_in_the_signer() {
        use pqtlsn_mpc::signer::{bind_socket, my_uid, serve_signer, RemoteSigner, Signer, SignerPolicy};
        use std::os::unix::fs::PermissionsExt;
        let d = std::path::PathBuf::from("/tmp").join(format!("pqs-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        let key = crate::release_key::JortsSeat::new(crate::jorts::JortsKey::generate([0x33; 32], [1; 20], 10), None).unwrap();
        let pk = key.public_key();
        // The signer reads the chain itself: the same request account, on its own view of it.
        let (chain, _) = seat_on_chain(Arc::new(ProbeKey(pk)));
        let ext = Arc::new(crate::signer::JortsExtension::new(key, chain.clone()));
        let policy = SignerPolicy { servers: Some(vec!["a.test".into()]), ..SignerPolicy::default() };
        let signer = Arc::new(Signer::new(pqtlsn_crypto::mldsa::SigningKey::from_seed(&[3; 32]), policy, None).unwrap().with_extension(ext.clone()));
        let me = my_uid();
        let listener = bind_socket(&d.join("s"), &[me]).unwrap();
        std::thread::spawn(move || serve_signer(&listener, &signer, &[me], 8));
        let remote = crate::signer::RemoteReleaseKey::of(Arc::new(RemoteSigner::connect(&d.join("s"), me).unwrap())).unwrap().unwrap();
        // The test's chain is the one the signer reads: run the hold against it.
        let (_, seat) = seat_on_chain(Arc::new(ProbeKey(pk)));
        let seat = ChainSeat { view: chain.clone(), releaser: chain.clone(), release_key: Arc::new(remote), ..seat };
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let m = message(1);
        let endorsement = hold.endorse(&m, &records(), &MASKED).unwrap();
        assert_eq!(ext.key().remaining(), 1024 - 1);
        prover(&chain, SUBMITTER_SEED).commit(&m, &endorsement, &records(), &PAD, Some(&SALT)).unwrap();
        hold.committed(&m).unwrap();
        hold.release(&m, &MASKED).unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A key that only names its public key.
    struct ProbeKey([u8; pqtlsn_sol_wire::jorts::PK_LEN]);

    impl ReleaseKey for ProbeKey {
        fn public_key(&self) -> [u8; pqtlsn_sol_wire::jorts::PK_LEN] {
            self.0
        }
        fn height(&self) -> usize {
            10
        }
        fn endorse(&self, _: &[u8], _: &[u8; 32], _: &Endorsement) -> Result<Vec<u8>> {
            Err(MpcError::Refused("a probe signs nothing"))
        }
    }

    /// Fix 1 and coordinator (b), seat side: the commit-by slot a seat signs is one commit window
    /// past its finalized slot or the deadline, whichever comes first; a deadline that leaves no
    /// slot past the finalized lag, or a key that would expire inside the release window of the
    /// commit-by slot, gets no endorsement and spends no leaf.
    #[test]
    fn the_hold_signs_a_commit_by_slot_inside_the_deadline_and_the_keys_life() {
        use pqtlsn_sol_wire::account::seat as st;
        let key = jorts_seat();
        let (chain, seat) = seat_on_chain(key.clone());
        let near = START + 100;
        chain.register(ACCT, solana_address(&REQUESTER_SEED), near, [0; 32]);
        let m = message(1);
        let bytes = seat.hold_for(ACCT, submitter(), LINK.to_vec()).endorse(&m, &records(), &MASKED).unwrap();
        assert_eq!(endorsed(&chain, &m, &records(), &bytes).commit_by, near, "capped at the deadline");
        chain.register(ACCT, solana_address(&REQUESTER_SEED), START + FINALITY_SLOTS, [0; 32]);
        assert!(seat.hold_for(ACCT, submitter(), LINK.to_vec()).endorse(&message(2), &records(), &MASKED).is_err(), "no slot to land in");
        chain.register(ACCT, solana_address(&REQUESTER_SEED), DEADLINE, [0; 32]);
        let short = request::release_end(START + commit_window(22)) - 1;
        chain.edit(&SEAT, |b| b[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&short.to_le_bytes()));
        assert!(seat.hold_for(ACCT, submitter(), LINK.to_vec()).endorse(&message(3), &records(), &MASKED).is_err(), "key expires in the window");
        assert_eq!(key.remaining(), 1024 - 1, "only the first endorsement spent a leaf");
        chain.edit(&SEAT, |b| b[st::EXPIRY..st::EXPIRY + 8].copy_from_slice(&(short + 1).to_le_bytes()));
        // The request made again keeps its instance on this fake chain (its slot has not moved),
        // so this seat's book still holds the first endorsement (`Sessions`): a seat process whose
        // book starts afresh shows the key's rule alone.
        let seat = ChainSeat { sessions: Sessions::default(), ..seat };
        assert!(seat.hold_for(ACCT, submitter(), LINK.to_vec()).endorse(&message(4), &records(), &MASKED).is_ok(), "key lives through the window");
    }

    /// No claim: a request may be committed by any session. A commitment of this instance by
    /// another session (another seat, statement, records, lock or commit-by slot) ends the hold
    /// with [`OTHER_COMMITMENT`], which the notary does not charge to the submitter, and releases
    /// nothing. An endorsed session nobody commits spends its leaf and ends, once a finalized slot
    /// past its commit-by slot shows, with an error that is not [`OTHER_COMMITMENT`]: the notary
    /// charges it to the submitter key the admission names. Neither is a commitment of another
    /// instance at the address.
    #[test]
    fn the_hold_releases_only_for_its_own_commitment() {
        let m = message(1);
        let others: [(&str, fn(Endorsement) -> Endorsement); 5] = [
            ("another seat", |e| Endorsement { seat: [0x77; 32], ..e }),
            ("another statement", |e| Endorsement { statement_digest: [0x99; 32], ..e }),
            ("other records", |e| Endorsement { resp_commit: [0x97; 32], ..e }),
            ("another lock", |e| Endorsement { lock: [0x98; 32], ..e }),
            ("another commit-by slot", |e| Endorsement { commit_by: e.commit_by - 1, ..e }),
        ];
        for (what, other) in others {
            let key = jorts_seat();
            let (chain, seat) = seat_on_chain(key.clone());
            let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
            let endorsement = hold.endorse(&m, &records(), &MASKED).unwrap();
            let e = endorsed(&chain, &m, &records(), &endorsement);
            assert!(chain.post_commitment(&other(e), &submitter(), 1, &PAD), "{what}");
            assert_eq!(hold.committed(&m), Err(MpcError::Refused(OTHER_COMMITMENT)), "{what}");
            assert!(hold.release(&m, &MASKED).is_err(), "{what}");
            assert!(chain.releases.lock().unwrap().is_empty(), "{what}: nothing released");
        }
        // Endorsed, never committed: the leaf is spent, and once the commit-by slot passed at
        // finalized the end is the submitter's failure.
        let key = jorts_seat();
        let (chain, seat) = seat_on_chain(key.clone());
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let e = endorsed(&chain, &m, &records(), &hold.endorse(&m, &records(), &MASKED).unwrap());
        assert_eq!(key.remaining(), 1024 - 1, "the leaf moved");
        *chain.slot.lock().unwrap() = e.commit_by;
        let passed = hold.committed(&m).unwrap_err();
        assert_ne!(passed, MpcError::Refused(OTHER_COMMITMENT));
        // The address closed and made again (after the deadline) and committed by another
        // session: not this instance's commitment, so not OTHER_COMMITMENT either.
        let (chain, seat) = seat_on_chain(jorts_seat());
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let e = endorsed(&chain, &m, &records(), &hold.endorse(&m, &records(), &MASKED).unwrap());
        *chain.slot.lock().unwrap() = DEADLINE + 1;
        chain.register(ACCT, solana_address(&REQUESTER_SEED), 2 * DEADLINE, [0; 32]);
        let next = Endorsement { instance: DEADLINE + 1, commit_by: DEADLINE + 100, ..e };
        assert!(chain.post_commitment(&next, &submitter(), 1, &PAD));
        let gone = hold.committed(&m).unwrap_err();
        assert_ne!(gone, MpcError::Refused(OTHER_COMMITMENT), "another instance");
        assert!(chain.releases.lock().unwrap().is_empty());
    }

    /// Fix 1 (GLM F1, lifecycle C4): the hold keeps its token, and waits, until a finalized slot at
    /// or past its commit-by slot shows; so a prover that commits in the last slot `Commit` takes,
    /// however long after the endorsement, is released. Once that slot has passed with no
    /// commitment, the hold ends and the program takes no commitment of the endorsement.
    #[test]
    fn the_hold_keeps_its_token_until_commit_by_has_passed() {
        let (chain, seat) = seat_on_chain(jorts_seat());
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let m = message(1);
        let endorsement = hold.endorse(&m, &records(), &MASKED).unwrap();
        let e = endorsed(&chain, &m, &records(), &endorsement);
        let waiting = {
            let m = m.clone();
            std::thread::spawn(move || hold.committed(&m).and_then(|()| hold.release(&m, &MASKED)))
        };
        // The chain moves on, a slot every millisecond, to the commit-by slot's eve: far longer
        // than the session's own phases, and the hold is still there.
        for s in START..e.commit_by {
            *chain.slot.lock().unwrap() = s;
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!waiting.is_finished(), "the hold waits while the commit-by slot is ahead");
        commit_at_the_tip(&chain, &m, &endorsement).unwrap();
        waiting.join().unwrap().unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 1, "the last-slot commitment is released");
        // Endorsed and not committed by the commit-by slot: the hold ends, and a later `Commit` is
        // refused (LATE), so no commitment is left that the seat would not release.
        let (chain, seat) = seat_on_chain(jorts_seat());
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let endorsement = hold.endorse(&m, &records(), &MASKED).unwrap();
        let e = endorsed(&chain, &m, &records(), &endorsement);
        *chain.slot.lock().unwrap() = e.commit_by;
        assert!(hold.committed(&m).is_err());
        assert!(prover(&chain, SUBMITTER_SEED).commit(&m, &endorsement, &records(), &PAD, Some(&SALT)).is_err(), "the prover refuses first");
        assert_eq!(commit_at_the_tip(&chain, &m, &endorsement), Err(MpcError::Refused("the program refused the commitment: LATE")));
        assert!(chain.pending.lock().unwrap().is_empty() && chain.releases.lock().unwrap().is_empty());
    }

    /// A view of `chain` that runs `hook` once, right after it answered the account `at`: the
    /// root moving between two reads of one round.
    struct Racing {
        chain: Arc<FakeChain>,
        at: [u8; 32],
        hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl ChainView for Racing {
        fn cluster(&self) -> Cluster {
            self.chain.cluster
        }
        fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
            let a = self.chain.account(address);
            if *address == self.at {
                let hook = self.hook.lock().unwrap().take();
                if let Some(f) = hook {
                    f();
                }
            }
            a
        }
        fn owner(&self, address: &[u8; 32]) -> Result<Option<[u8; 32]>> {
            self.chain.owner(address)
        }
        fn slot(&self) -> Result<u64> {
            self.chain.slot()
        }
    }

    /// Fix 5 (GLM F5, lifecycle C5): the wait reads the finalized slot first, then the account. A
    /// view answers the account from a root older than the next slot it gives: the prover's
    /// `Commit` lands in the last slot before the commit-by slot just after the account read and
    /// the slot passes it. The hold does not take the passed slot with the earlier account for
    /// "never committed": it reads again, sees its commitment and releases it.
    #[test]
    fn a_commit_in_the_last_slot_before_commit_by_is_released() {
        let (chain, seat) = seat_on_chain(jorts_seat());
        let racing = Arc::new(Racing { chain: chain.clone(), at: ACCT, hook: Mutex::new(None) });
        let seat = ChainSeat { view: racing.clone(), ..seat };
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let m = message(1);
        let endorsement = hold.endorse(&m, &records(), &MASKED).unwrap();
        let commit_by = endorsed(&chain, &m, &records(), &endorsement).commit_by;
        *chain.slot.lock().unwrap() = commit_by - 1;
        let (c, m2, en) = (chain.clone(), m.clone(), endorsement.clone());
        *racing.hook.lock().unwrap() = Some(Box::new(move || {
            commit_at_the_tip(&c, &m2, &en).unwrap();
            *c.slot.lock().unwrap() = commit_by;
        }));
        hold.committed(&m).unwrap();
        hold.release(&m, &MASKED).unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 1);
    }

    /// A view of `chain` whose next `fail` reads (slot or account) fail, then whose next `absent`
    /// account reads answer no account; honest afterwards.
    struct Flaky {
        chain: Arc<FakeChain>,
        fail: Mutex<usize>,
        absent: Mutex<usize>,
    }

    impl Flaky {
        fn failing(&self) -> bool {
            let mut n = self.fail.lock().unwrap();
            let f = *n > 0;
            *n = n.saturating_sub(1);
            f
        }
    }

    impl ChainView for Flaky {
        fn cluster(&self) -> Cluster {
            self.chain.cluster
        }
        fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
            if self.failing() {
                return Err(MpcError::Protocol("validator RPC status"));
            }
            let mut absent = self.absent.lock().unwrap();
            if *absent > 0 {
                *absent -= 1;
                return Ok(None);
            }
            self.chain.account(address)
        }
        fn owner(&self, address: &[u8; 32]) -> Result<Option<[u8; 32]>> {
            self.chain.owner(address)
        }
        fn slot(&self) -> Result<u64> {
            if self.failing() {
                return Err(MpcError::Protocol("validator RPC status"));
            }
            self.chain.slot()
        }
    }

    /// Fix 6 and coordinator (c) (GLM F4): a failed read, or a read that shows no account, ends
    /// neither the wait for the commitment nor the posting of the release: both read again until
    /// the chain ends them. And an RPC view asks an endpoint that failed again, as it asks
    /// endpoints that disagree, instead of failing the read.
    #[test]
    fn a_failing_read_does_not_end_the_wait() {
        let (chain, seat) = seat_on_chain(jorts_seat());
        let flaky = Arc::new(Flaky { chain: chain.clone(), fail: Mutex::new(0), absent: Mutex::new(0) });
        let seat = ChainSeat { view: flaky.clone(), ..seat };
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let m = message(1);
        let endorsement = hold.endorse(&m, &records(), &MASKED).unwrap();
        prover(&chain, SUBMITTER_SEED).commit(&m, &endorsement, &records(), &PAD, Some(&SALT)).unwrap();
        (*flaky.fail.lock().unwrap(), *flaky.absent.lock().unwrap()) = (7, 3);
        hold.committed(&m).unwrap();
        (*flaky.fail.lock().unwrap(), *flaky.absent.lock().unwrap()) = (7, 3);
        hold.release(&m, &MASKED).unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 1);
        assert_eq!(*flaky.fail.lock().unwrap(), 0, "every failure was read through");
        // The RPC view: an endpoint answering 500 once, then the account (none).
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let ok = r#"{"jsonrpc":"2.0","result":{"context":{"slot":100},"value":null},"id":1}"#;
            for (i, mut s) in l.incoming().flatten().enumerate() {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                let a = if i == 0 {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok}", ok.len())
                };
                let _ = s.write_all(a.as_bytes());
            }
        });
        let view = RpcChain::of(Cluster { program_id: [1; 32], genesis: [3; 32] }, vec![Endpoint::Loopback(addr)], Commitment::Finalized);
        view.on_cluster[0].set(()).unwrap();
        assert_eq!(ChainView::account(&view, &[2; 32]), Ok(None), "the 500 is asked again");
    }

    /// Fix 4 (lifecycle C6): the seat journals the token and its masked secret before the
    /// endorsement is signed. A seat process that endorsed, went away before the prover committed,
    /// and starts again releases that commitment from its journal. An asymmetric-engine session is
    /// not released so (its proof was never verified), nor is one whose request another session
    /// committed; nothing is owed once the release landed.
    #[test]
    fn a_restarted_seat_releases_a_commitment_it_endorsed_before_the_restart() {
        use crate::release_key::ReleaseJournal;
        use pqtlsn_mpc::session::Engine;
        let dir = std::env::temp_dir().join(format!("pqtlsn-releases-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        std::fs::create_dir_all(&dir).unwrap();
        let path = ReleaseJournal::path_in(&dir, &SEAT);
        let (chain, seat) = seat_on_chain(jorts_seat());
        let program = chain.cluster.program_id;
        let (asym, raced) = ([0xa1; 32], [0xa2; 32]);
        chain.register(raced, solana_address(&REQUESTER_SEED), DEADLINE, [0; 32]);
        // An asymmetric session is the requester's own (a pool request is authenticated-only).
        chain.register(asym, submitter(), DEADLINE, [0; 32]);
        chain.set_self_mode(asym);
        let journal = Arc::new(ReleaseJournal::open(&path, &program, &SEAT).unwrap());
        let seat = ChainSeat { journal: Some(journal.clone()), ..seat };
        let mut sessions = Vec::new();
        for (sid, request, engine) in [(1, ACCT, Engine::Authenticated), (2, asym, Engine::Asymmetric), (3, raced, Engine::Authenticated)] {
            let m = message_for(sid, &request, &submitter(), engine);
            let bytes = seat.hold_for(request, submitter(), LINK.to_vec()).endorse(&m, &records(), &MASKED).unwrap();
            sessions.push((request, m, bytes));
        }
        // The seat process is gone (every hold, and the journal's lock, with it). The provers
        // commit; the third request was committed by another session first.
        drop((seat, journal));
        for (request, m, bytes) in &sessions[..2] {
            ChainProver { request: *request, ..prover(&chain, SUBMITTER_SEED) }.commit(m, bytes, &records(), &PAD, Some(&SALT)).unwrap();
        }
        let other = Endorsement {
            program_id: program,
            request: raced,
            instance: START,
            attempt: 0,
            seat: SEAT,
            statement_digest: [0x99; 32],
            resp_commit: [0x97; 32],
            lock: [0x98; 32],
            commit_by: START + 10,
        };
        assert!(chain.post_commitment(&other, &[3; 32], 1, &PAD));
        // Started again: the journal read back owes exactly the authenticated session committed
        // with its endorsement.
        let journal = ReleaseJournal::open(&path, &program, &SEAT).unwrap();
        assert_eq!(journal.entries().len(), 3);
        let owed = pending_releases(&journal, &*chain).unwrap();
        assert_eq!(owed.len(), 1, "{owed:?}");
        let lock = pqtlsn_sol_wire::release::endorsement_parts(&sessions[0].2).unwrap().lock;
        assert_eq!((owed[0].endorsement.request, owed[0].endorsement.lock, owed[0].masked), (ACCT, *lock, MASKED));
        release_pending(&owed[0], &*chain, &*chain, Duration::from_millis(1)).unwrap();
        let posted = chain.releases.lock().unwrap().clone();
        assert_eq!(posted.len(), 1);
        assert_eq!((posted[0].0, posted[0].1), (ACCT, MASKED));
        assert_eq!(pqtlsn_sol_wire::release::lock(&pqtlsn_crypto::keccak::Keccak256, &posted[0].2), *lock, "the journaled token opens the lock");
        assert!(pending_releases(&journal, &*chain).unwrap().is_empty(), "released: nothing owed");
        drop(journal);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A restart before the prover's commitment: the journaled session is owed while its request
    /// is open before the commit-by slot, and released once the commitment comes.
    #[test]
    fn a_restarted_seat_waits_for_a_commitment_still_to_come() {
        use crate::release_key::ReleaseJournal;
        let dir = std::env::temp_dir().join(format!("pqtlsn-releases-open-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        std::fs::create_dir_all(&dir).unwrap();
        let path = ReleaseJournal::path_in(&dir, &SEAT);
        let (chain, seat) = seat_on_chain(jorts_seat());
        let program = chain.cluster.program_id;
        let journal = Arc::new(ReleaseJournal::open(&path, &program, &SEAT).unwrap());
        let m = message_for(1, &ACCT, &submitter(), pqtlsn_mpc::session::Engine::Authenticated);
        let bytes =
            ChainSeat { journal: Some(journal.clone()), ..seat }.hold_for(ACCT, submitter(), LINK.to_vec()).endorse(&m, &records(), &MASKED).unwrap();
        drop(journal);
        let journal = ReleaseJournal::open(&path, &program, &SEAT).unwrap();
        let owed = pending_releases(&journal, &*chain).unwrap();
        assert_eq!(owed.len(), 1, "open before the commit-by slot: still owed");
        let releasing = {
            let (p, c) = (owed[0], chain.clone());
            std::thread::spawn(move || release_pending(&p, &*c, &*c, Duration::from_millis(1)))
        };
        std::thread::sleep(Duration::from_millis(20));
        prover(&chain, SUBMITTER_SEED).commit(&m, &bytes, &records(), &PAD, Some(&SALT)).unwrap();
        releasing.join().unwrap().unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 1);
        // Another chain where the request is still open but its commit-by slot has passed at
        // finalized: nothing is owed.
        let (chain, _) = seat_on_chain(jorts_seat());
        *chain.slot.lock().unwrap() = START + commit_window(22);
        assert!(pending_releases(&journal, &*chain).unwrap().is_empty(), "the commit-by slot passed uncommitted");
        drop(journal);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// P6: the prover checks the seat's endorsement before it sends anything, as `Commit` will:
    /// a signature by another key, over another statement, lock, seat, instance or records, on a
    /// leaf a commitment already took, or with a commit-by slot already behind the cluster, is
    /// refused and nothing is posted (the pad is never published for a `Commit` that would fail);
    /// the first valid commitment wins and a second fails.
    #[test]
    fn the_prover_commits_only_a_valid_endorsement_and_the_first_commitment_wins() {
        let key = jorts_seat();
        let (chain, seat) = seat_on_chain(key.clone());
        let m = message(1);
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let good = hold.endorse(&m, &records(), &MASKED).unwrap();
        let p = prover(&chain, SUBMITTER_SEED);
        let other_key = crate::jorts::JortsKey::generate([0x44; 32], [2; 20], 10);
        let e = endorsed(&chain, &m, &records(), &good);
        let h = pqtlsn_crypto::keccak::Keccak256;
        let forged = e.in_buffer(&other_key.sign(0, &e.digest(&h), &[1; 20]).unwrap()).unwrap();
        let mut flipped = good.clone();
        flipped[0] ^= 1;
        let mut later = good.clone();
        later[32] ^= 1;
        for (bytes, what) in [
            (&forged[..], "another key"),
            (&flipped[..], "another lock"),
            (&later[..], "another commit-by slot"),
            (&good[..good.len() - 1], "cut short"),
        ] {
            assert!(p.commit(&m, bytes, &records(), &PAD, Some(&SALT)).is_err(), "{what}");
        }
        let at_other_seat = ChainProver { seat: [0x77; 32], ..p.clone() };
        assert!(at_other_seat.commit(&m, &good, &records(), &PAD, Some(&SALT)).is_err(), "named for another seat");
        // Fix 3: records other than the ones the seat endorsed.
        let mut other_records = records();
        other_records[0][7] ^= 1;
        assert!(p.commit(&m, &good, &other_records, &PAD, Some(&SALT)).is_err(), "other records than the endorsed");
        // The commit-by slot no longer ahead of the cluster's newest slot.
        *chain.slot.lock().unwrap() = e.commit_by - FINALITY_SLOTS;
        assert!(p.commit(&m, &good, &records(), &PAD, Some(&SALT)).is_err(), "too late to land");
        *chain.slot.lock().unwrap() = START;
        assert!(chain.pending.lock().unwrap().is_empty(), "nothing posted");
        p.commit(&m, &good, &records(), &PAD, Some(&SALT)).unwrap();
        assert!(chain.pending.lock().unwrap().len() == 1);
        // The leaf is now marked: the same endorsement is refused before anything is sent, and a
        // second session's commitment, valid or not, does not land.
        let parts = pqtlsn_sol_wire::release::endorsement_parts(&good).unwrap();
        assert!(check_endorsement(&*chain, &e, &parts).is_err(), "leaf used");
        let other = prover(&chain, [0x66; 32]);
        let m2 = message_by(2, &solana_address(&[0x66; 32]));
        let mut hold2 = seat.hold_for(ACCT, solana_address(&[0x66; 32]), LINK.to_vec());
        assert!(hold2.endorse(&m2, &records(), &MASKED).is_err(), "the request is committed: no second endorsement");
        assert!(other.commit(&m2, &good, &records(), &PAD, Some(&SALT)).is_err());
        assert_eq!(chain.pending.lock().unwrap().len(), 1);
    }

    /// sol-review F7: a seat releases only while its own account holds its key and owner and
    /// names its link key (the account may change after admission); A8: a commitment that is
    /// posted but never finalized releases nothing; a request no longer open is not endorsed.
    #[test]
    fn the_hold_releases_nothing_for_another_seat_account_or_without_a_final_commitment() {
        for (other_owner, other_link) in [(true, false), (false, true)] {
            let key = jorts_seat();
            let (chain, seat) = seat_on_chain(key.clone());
            let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
            let m = message(1);
            let endorsement = hold.endorse(&m, &records(), &MASKED).unwrap();
            prover(&chain, SUBMITTER_SEED).commit(&m, &endorsement, &records(), &PAD, Some(&SALT)).unwrap();
            hold.committed(&m).unwrap();
            let owner = if other_owner { [0xee; 32] } else { OWNER };
            let l: &[u8] = if other_link { b"another link key" } else { LINK };
            chain.add_seat(SEAT, owner, key.public_key(), key.height(), l);
            assert!(hold.release(&m, &MASKED).is_err());
            assert!(chain.releases.lock().unwrap().is_empty());
        }
        let (chain, seat) = seat_on_chain(jorts_seat());
        *chain.never_finalize.lock().unwrap() = true;
        let m = message(1);
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let endorsement = hold.endorse(&m, &records(), &MASKED).unwrap();
        prover(&chain, SUBMITTER_SEED).commit(&m, &endorsement, &records(), &PAD, Some(&SALT)).unwrap();
        *chain.slot.lock().unwrap() = endorsed(&chain, &m, &records(), &endorsement).commit_by;
        assert!(hold.committed(&m).is_err(), "posted, never finalized by the commit-by slot");
        // Committed by another session before this one's statement is ready: no endorsement, no leaf.
        let key = jorts_seat();
        let (chain, seat) = seat_on_chain(key.clone());
        let other = Endorsement {
            program_id: chain.cluster.program_id,
            request: ACCT,
            instance: START,
            attempt: 0,
            seat: SEAT,
            statement_digest: [0x99; 32],
            resp_commit: [0x77; 32],
            lock: [0x98; 32],
            commit_by: START + 10,
        };
        assert!(chain.post_commitment(&other, &[3; 32], 1, &PAD));
        assert!(seat.hold_for(ACCT, submitter(), LINK.to_vec()).endorse(&message(1), &records(), &MASKED).is_err());
        assert_eq!(key.remaining(), 1024, "no leaf spent");
    }

    /// Item 6 and review K9, as the attribution build leaves them: a chain seat admits a deferred
    /// session only for an open request that lists it, for a submitter the request allows (self
    /// mode: its requester; a named prover: that key) and that proved its key over the session id;
    /// under `prover_accounts` only for a listed prover key and the Solana key listed with it;
    /// only for a session the table serves; only under the context of this seat's program and
    /// genesis, the request, the submitter and this seat. The charged key is the submitter's.
    #[test]
    fn a_chain_seat_admits_only_an_allowed_proven_submitter_of_an_open_request_listing_it() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::release::{Admission, DeferredSeat};
        use pqtlsn_mpc::session::{Config, Mode};
        use pqtlsn_sol_wire::context::Admission as Block;
        let (chain, seat) = seat_on_chain(jorts_seat());
        let (my_seed, their_seed) = ([5u8; 32], [6u8; 32]);
        let (mine, theirs) = (solana_address(&my_seed), solana_address(&their_seed));
        chain.register([9; 32], [1; 32], 1_000, [0; 32]);
        let prover_key = [7u8; 32];
        let listed = ChainSeat { prover_accounts: Some(vec![(prover_key, mine)]), ..seat.clone() };
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        runs_registered(&mut cfg);
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        let sid = [0x51; 32];
        let cluster = chain.cluster;
        let ctx = |request: [u8; 32], submitter: [u8; 32]| session_context(&cluster, &request, &submitter, &SEAT);
        let admit_with = |s: &ChainSeat, proof: &[u8], context: [u8; 32], prover: &[u8; 32], cfg: Config| {
            let c = Config { context, ..cfg };
            s.admit(&Admission { cfg: &c, sid: &sid, prover_key: prover, seat_key: LINK, proof })
                .map(|(_, charged)| charged)
                .map_err(|v| v.verdict.name)
        };
        let admit = |s: &ChainSeat, request: [u8; 32], seed: &[u8; 32]| {
            let sub = solana_address(seed);
            let block = Block { request, submitter: sub, submitter_sig: submitter_proof(seed, &sid) }.to_bytes();
            admit_with(s, &block, ctx(request, sub), &prover_key, cfg)
        };
        let ok = ctx([9; 32], mine);
        assert_eq!(admit(&seat, [3; 32], &my_seed), Err("request not open"), "no such request");
        assert_eq!(admit(&seat, [9; 32], &my_seed), Ok(Some(mine)), "charged to the submitter");
        // Another key's signature over the session, or a bare signature without the block.
        let wrong_sig = Block { request: [9; 32], submitter: mine, submitter_sig: submitter_proof(&their_seed, &sid) }.to_bytes();
        assert_eq!(admit_with(&seat, &wrong_sig, ok, &prover_key, cfg), Err("submitter not proven"));
        assert_eq!(admit_with(&seat, &submitter_proof(&my_seed, &sid), ok, &prover_key, cfg), Err("submitter not proven"));
        let block = Block { request: [9; 32], submitter: mine, submitter_sig: submitter_proof(&my_seed, &sid) }.to_bytes();
        for (context, what) in [
            (session_context(&Cluster { program_id: [0x77; 32], ..cluster }, &[9; 32], &mine, &SEAT), "another program"),
            (session_context(&Cluster { genesis: [0x77; 32], ..cluster }, &[9; 32], &mine, &SEAT), "another genesis"),
            (ctx([8; 32], mine), "another request"),
            (ctx([9; 32], theirs), "another submitter"),
            (session_context(&cluster, &[9; 32], &mine, &[0x77; 32]), "another seat"),
            ([9; 32], "the bare request address"),
        ] {
            assert_eq!(admit_with(&seat, &block, context, &prover_key, cfg), Err("context not the request's"), "{what}");
        }
        // A request that does not list this seat.
        chain.set_seats([9; 32], &[[0x77; 32]]);
        assert_eq!(admit(&seat, [9; 32], &my_seed), Err("seat not listed"));
        chain.set_seats([9; 32], &[[0x77; 32], SEAT]);
        assert_eq!(admit(&seat, [9; 32], &my_seed), Ok(Some(mine)), "listed second of two");
        // One listed prover: that key only. Self mode: the requester only.
        chain.set_provers([9; 32], &[theirs]);
        assert_eq!(admit(&seat, [9; 32], &my_seed), Err("submitter not allowed"), "another listed prover");
        assert_eq!(admit(&seat, [9; 32], &their_seed), Ok(Some(theirs)), "the listed prover");
        // A fallback (listed second): refused while the first prover's window runs at the seat's
        // finalized slot, served from its last slot on; a reopen starts the window again.
        let opened = *chain.slot.lock().unwrap();
        chain.set_opened([9; 32], opened);
        chain.set_provers([9; 32], &[theirs, mine]);
        let edge = opened + request::PROVER_WINDOW_SLOTS;
        for (slot, want) in [(opened, Err("submitter's window not open")), (edge - 1, Err("submitter's window not open")), (edge, Ok(Some(mine)))] {
            *chain.slot.lock().unwrap() = slot;
            assert_eq!(admit(&seat, [9; 32], &my_seed), want, "the fallback at slot {slot}");
            assert_eq!(admit(&seat, [9; 32], &their_seed), Ok(Some(theirs)), "the first listed at slot {slot}");
        }
        assert_eq!(
            check_registered(&*chain, &[9; 32], &SEAT, &mine),
            Ok(Registration::read(&chain.account(&[9; 32]).unwrap().unwrap()).unwrap()),
            "the same rule at the view's slot"
        );
        chain.set_opened([9; 32], edge);
        assert_eq!(
            check_registered(&*chain, &[9; 32], &SEAT, &mine),
            Err(NotServable::NotYet { request: [9; 32], submitter: mine, from: edge + request::PROVER_WINDOW_SLOTS, slot: edge }),
            "reopened at this slot: the window runs again"
        );
        *chain.slot.lock().unwrap() = opened;
        chain.set_opened([9; 32], opened);
        chain.set_provers([9; 32], &[]);
        chain.register([0x0a; 32], mine, 1_000, [0; 32]);
        chain.set_self_mode([0x0a; 32]);
        assert_eq!(admit(&seat, [0x0a; 32], &their_seed), Err("submitter not allowed"), "self mode, not the requester");
        assert_eq!(admit(&seat, [0x0a; 32], &my_seed), Ok(Some(mine)), "self mode, the requester");
        // Under `prover_accounts`.
        assert_eq!(admit(&listed, [9; 32], &their_seed), Err("prover not the request's submitter"), "another key's Solana key");
        assert_eq!(admit_with(&listed, &block, ok, &[3; 32], cfg), Err("prover not the request's submitter"), "an unlisted prover key");
        assert_eq!(admit(&listed, [9; 32], &my_seed), Ok(Some(mine)));
        assert_eq!(listed.prepares_for(&prover_key), Some(true));
        assert_eq!(listed.prepares_for(&[3; 32]), Some(false));
        let aes = Config { suite: CipherSuite::Aes128GcmSha256, ..cfg };
        assert_eq!(
            admit_with(&seat, &block, ok, &prover_key, aes),
            Err("DeclaredSuite"),
            "a request declaring ChaCha20-Poly1305, an AES-128-GCM session"
        );
        chain.set_suite([9; 32], request::SUITE_AES_128_GCM);
        assert_eq!(admit_with(&seat, &block, ok, &prover_key, aes), Ok(Some(mine)), "a pool request declaring AES-128-GCM, under it");
        let aes256 = Config { suite: CipherSuite::Aes256GcmSha384, ..cfg };
        assert_eq!(admit_with(&seat, &block, ok, &prover_key, aes256), Err("DeclaredSuite"), "a session the table never serves");
        chain.set_suite([9; 32], request::SUITE_CHACHA20_POLY1305);
        // Round 3: a template longer than the session's request is refused at the hello (its
        // encoding is the text and 8 bytes); a struck seat is refused there too.
        chain.set_template_len([9; 32], (cfg.max_request_len + 9) as u16);
        assert_eq!(admit(&seat, [9; 32], &my_seed), Err("template too long"));
        chain.set_template_len([9; 32], (cfg.max_request_len + 8) as u16);
        assert_eq!(admit(&seat, [9; 32], &my_seed), Ok(Some(mine)), "a template of exactly the session's request");
        chain.edit(&[9; 32], |b| b[request::STRUCK] = 0b10);
        assert_eq!(admit(&seat, [9; 32], &my_seed), Err("seat struck"), "struck as the second of the two listed");
        chain.edit(&[9; 32], |b| b[request::STRUCK] = 0b01);
        assert_eq!(admit(&seat, [9; 32], &my_seed), Ok(Some(mine)), "the other listed seat struck");
        chain.edit(&[9; 32], |b| b[request::STRUCK] = 0);
        // A request past its deadline, or committed, is not open.
        chain.set_state([9; 32], request::COMMITTED);
        assert_eq!(admit(&seat, [9; 32], &my_seed), Err("request not open"));
        for name in [
            "seat not listed",
            "seat struck",
            "template too long",
            "submitter not allowed",
            "submitter's window not open",
            "request busy",
            "context not the request's",
            "ChainSuite",
            "ChainSplit",
            "EngineNotAllowed",
        ] {
            assert!(seat.verdicts().iter().any(|v| v.name == name), "{name}");
        }
        // The prover's side: it names its request, submitter and seat, and proves its key, for a
        // session under its own context only.
        chain.register([0x0b; 32], [1; 32], 1_000, [0; 32]);
        let p = ChainProver { request: [0x0b; 32], ..prover(&chain, my_seed) };
        assert_eq!(p.context(), ctx([0x0b; 32], mine));
        assert!(p.admission(&Config { context: ctx([8; 32], mine), ..cfg }, &sid).is_err(), "another request's context");
        let block = p.admission(&Config { context: p.context(), ..cfg }, &sid).unwrap();
        assert_eq!(admit_with(&seat, &block, p.context(), &prover_key, cfg), Ok(Some(mine)));
    }

    /// Change 4 and fix 7: a seat bounds the sessions it runs per request up to their endorsement,
    /// and serves the requester's own key outside the bound. A sitter that opens the bound's worth
    /// of sessions and stalls before the endorsement keeps out other provers (until its holds
    /// drop) but never the requester, whose sessions take no slot; a slot frees when its session
    /// endorses (what follows is a wait on the chain, and a prover that never commits does not
    /// keep others out through it) or when its hold drops; other requests are not affected.
    #[test]
    fn a_sitter_filling_the_bound_does_not_keep_the_requester_out() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::release::{Admission, DeferredSeat};
        use pqtlsn_mpc::session::{Config, Mode};
        use pqtlsn_sol_wire::context::Admission as Block;
        let (chain, seat) = seat_on_chain(jorts_seat());
        chain.register([0x0c; 32], [1; 32], DEADLINE, [0; 32]);
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        runs_registered(&mut cfg);
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        let admit = |request: [u8; 32], seed: [u8; 32]| {
            let sid = [seed[0]; 32];
            let sub = solana_address(&seed);
            let c = Config { context: session_context(&chain.cluster, &request, &sub, &SEAT), ..cfg };
            let block = Block { request, submitter: sub, submitter_sig: submitter_proof(&seed, &sid) }.to_bytes();
            seat.admit(&Admission { cfg: &c, sid: &sid, prover_key: &[7; 32], seat_key: LINK, proof: &block })
                .map(|(h, _)| h)
                .map_err(|v| v.verdict.name)
        };
        let sitters: Vec<_> = (0..MAX_SESSIONS_PER_REQUEST as u8).map(|i| admit(ACCT, [0x20 + i; 32]).unwrap()).collect();
        assert_eq!(seat.sessions.running(&ACCT), MAX_SESSIONS_PER_REQUEST);
        assert_eq!(admit(ACCT, [0x30; 32]).err(), Some("request busy"), "a non-requester over the bound");
        let requester: Vec<_> = (0..3).map(|_| admit(ACCT, REQUESTER_SEED).expect("the requester is always served")).collect();
        assert_eq!(seat.sessions.running(&ACCT), MAX_SESSIONS_PER_REQUEST, "the requester's sessions take no slot");
        assert!(admit([0x0c; 32], [0x30; 32]).is_ok(), "another request has slots of its own");
        let mut sitters = sitters.into_iter();
        // The first sitter's session reaches its endorsement and waits for a commitment it will
        // never post: its slot is free, the hold still there.
        let mut endorsed = sitters.next().unwrap();
        let bytes = endorsed.endorse(&message_by(0x20, &solana_address(&[0x20; 32])), &records(), &MASKED).unwrap();
        assert_eq!(seat.sessions.running(&ACCT), MAX_SESSIONS_PER_REQUEST - 1, "the endorsed session's slot is free");
        // While its endorsement is outstanding no stranger is admitted (`Sessions`); from its
        // commit-by slot on, the request's slots are open again.
        let commit_by = pqtlsn_sol_wire::release::endorsement_parts(&bytes).unwrap().commit_by;
        assert_eq!(admit(ACCT, [0x30; 32]).err(), Some(REQUEST_ENDORSED));
        *chain.slot.lock().unwrap() = commit_by;
        let third = admit(ACCT, [0x30; 32]).expect("a stranger is served once the sitter's window passed");
        assert_eq!(admit(ACCT, [0x31; 32]).err(), Some("request busy"));
        drop(sitters.next());
        assert!(admit(ACCT, [0x31; 32]).is_ok(), "a slot frees when its hold drops");
        drop((endorsed, third, requester));
    }

    /// E2-2's bound, case by case (`Sessions`): one outstanding endorsement per request at a seat.
    /// Two provers admitted before any endorsement race; the first to the endorsement step is
    /// endorsed with one leaf, the second refused there with the first's commit-by slot and no leaf,
    /// and the second admitted paid the harder puzzle. While the endorsement is outstanding a third
    /// prover is refused at its hello with that slot, at this seat only, and the requester is
    /// served and endorsed; at the commit-by slot a prover is admitted again. A restarted seat
    /// reads the bound back from its journal; a reopened attempt clears it; a committed request is
    /// refused by the usual rule.
    #[test]
    fn a_seat_holds_one_outstanding_endorsement_per_request() {
        use crate::release_key::ReleaseJournal;
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::release::{Admission, DeferredSeat};
        use pqtlsn_mpc::session::{Config, Mode};
        use pqtlsn_sol_wire::context::Admission as Block;
        const SEAT2: [u8; 32] = [0x5d; 32];
        let dir = std::env::temp_dir().join(format!("pqtlsn-bound-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        std::fs::create_dir_all(&dir).unwrap();
        let key = jorts_seat();
        let (chain, seat) = seat_on_chain(key.clone());
        let journal = Arc::new(ReleaseJournal::open(&ReleaseJournal::path_in(&dir, &SEAT), &chain.cluster.program_id, &SEAT).unwrap());
        let seat = ChainSeat { journal: Some(journal.clone()), ..seat };
        let key2 = Arc::new(crate::release_key::JortsSeat::new(crate::jorts::JortsKey::generate([0x35; 32], [3; 20], 10), None).unwrap());
        chain.add_seat(SEAT2, OWNER, key2.public_key(), key2.height(), LINK);
        chain.set_seats(ACCT, &[SEAT, SEAT2]);
        let seat2 = ChainSeat { address: SEAT2, release_key: key2, sessions: Sessions::default(), journal: None, ..seat.clone() };
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        runs_registered(&mut cfg);
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        let admit_at = |s: &ChainSeat, seed: [u8; 32]| {
            let sid = [seed[0]; 32];
            let sub = solana_address(&seed);
            let c = Config { context: session_context(&chain.cluster, &ACCT, &sub, &s.address), ..cfg };
            let block = Block { request: ACCT, submitter: sub, submitter_sig: submitter_proof(&seed, &sid) }.to_bytes();
            s.admit(&Admission { cfg: &c, sid: &sid, prover_key: &[7; 32], seat_key: LINK, proof: &block }).map(|(h, _)| h)
        };
        let admit = |seed: [u8; 32]| admit_at(&seat, seed);
        let endorse = |h: &mut Box<dyn SeatHold>, seed: [u8; 32]| h.endorse(&message_by(seed[0], &solana_address(&seed)), &records(), &MASKED);
        let refused_until = |r: std::result::Result<Box<dyn SeatHold>, Refusal>| match r {
            Err(Refusal { verdict, until: Some(until) }) if verdict.name == REQUEST_ENDORSED => until,
            Err(r) => panic!("refused otherwise: {r:?}"),
            Ok(_) => panic!("admitted"),
        };
        let left = || key.remaining();
        let before = left();
        // The race: both admitted, the second at the harder puzzle; the first to endorse wins.
        let (p1, p2, p3, p4) = ([0x41; 32], [0x42; 32], [0x43; 32], [0x44; 32]);
        let mut h1 = admit(p1).unwrap();
        let mut h2 = admit(p2).unwrap();
        assert_eq!((h1.extra_puzzle_bits(), h2.extra_puzzle_bits()), (0, CONCURRENT_PUZZLE_BITS), "the second concurrent session pays more");
        let won = endorse(&mut h1, p1).unwrap();
        let commit_by = pqtlsn_sol_wire::release::endorsement_parts(&won).unwrap().commit_by;
        assert_eq!(commit_by, START + commit_window(22));
        match endorse(&mut h2, p2) {
            Err(MpcError::RefusedUntil { verdict, until }) => assert_eq!((verdict.name, until), (REQUEST_ENDORSED, commit_by)),
            other => panic!("the race's loser is refused with the winner's commit-by slot: {other:?}"),
        }
        assert_eq!(before - left(), 1, "one leaf: the loser's refusal is before the key signs");
        assert_eq!(journal.entries().len(), 1, "one endorsement journaled");
        drop(h2);
        // The stall: a third prover is refused at its hello with the slot, at this seat only.
        assert_eq!(refused_until(admit(p3)), commit_by);
        assert!(admit_at(&seat2, p3).is_ok(), "the request's other seat is not held");
        let requester = admit(REQUESTER_SEED).expect("the requester is always served");
        let mut requester = requester;
        endorse(&mut requester, REQUESTER_SEED).expect("and endorsed");
        assert_eq!(before - left(), 2);
        *chain.slot.lock().unwrap() = commit_by - 1;
        assert_eq!(refused_until(admit(p3)), commit_by, "until the commit-by slot");
        // The window passed without a commitment: the next prover is admitted and endorsed (the
        // requester's endorsement, signed at START, reaches the same slot).
        *chain.slot.lock().unwrap() = commit_by;
        let mut h3 = admit(p3).expect("served at the commit-by slot");
        let third = endorse(&mut h3, p3).unwrap();
        let commit_by3 = pqtlsn_sol_wire::release::endorsement_parts(&third).unwrap().commit_by;
        assert_eq!(commit_by3, commit_by + commit_window(22));
        // A restart: a seat process with a fresh book reads the bound back from its journal.
        let restarted = ChainSeat { sessions: Sessions::default(), ..seat.clone() };
        assert_eq!(refused_until(admit_at(&restarted, p4)), commit_by3, "the journal keeps the bound across a restart");
        // A reopened attempt is a new one: the record of attempt 0 holds nothing.
        chain.edit(&ACCT, |b| b[request::ATTEMPT..request::ATTEMPT + 4].copy_from_slice(&1u32.to_le_bytes()));
        assert!(admit_at(&restarted, p4).is_ok(), "attempt 1 is admitted");
        chain.edit(&ACCT, |b| b[request::ATTEMPT..request::ATTEMPT + 4].copy_from_slice(&0u32.to_le_bytes()));
        // Committed: the usual rule.
        chain.set_state(ACCT, request::COMMITTED);
        assert_eq!(admit(p4).err().map(|r| r.verdict.name), Some("request not open"));
        assert!(seat.verdicts().iter().any(|v| v.name == REQUEST_ENDORSED));
        drop((h1, h3, requester));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The bound over a request's life: a griefer with a fresh key for every session, which never
    /// commits, gets at most [`max_endorsements`] endorsements (leaves) of one request at a seat, 1
    /// plus the request's remaining life over one commit window; its other sessions are refused at
    /// the hello, and none of its sessions is refused at the endorsement step.
    #[test]
    fn a_griefer_that_never_commits_spends_at_most_one_leaf_per_commit_window() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::release::{Admission, DeferredSeat};
        use pqtlsn_mpc::session::{Config, Mode};
        use pqtlsn_sol_wire::context::Admission as Block;
        let key = jorts_seat();
        let (chain, seat) = seat_on_chain(key.clone());
        let deadline = START + 3 * commit_window(22) + 100;
        chain.register([0x0d; 32], solana_address(&REQUESTER_SEED), deadline, [0; 32]);
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        runs_registered(&mut cfg);
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        let bound = max_endorsements(START, deadline, commit_window(22));
        assert_eq!(bound, 4, "three whole windows and one cut at the deadline");
        let (before, mut refused, mut endorsed) = (key.remaining(), 0, 0);
        for i in 0..200u32 {
            let slot = *chain.slot.lock().unwrap();
            if slot >= deadline {
                break;
            }
            let seed = pqtlsn_crypto::keccak::sha3_256(&i.to_le_bytes());
            let (sid, sub) = ([seed[0]; 32], solana_address(&seed));
            let c = Config { context: session_context(&chain.cluster, &[0x0d; 32], &sub, &SEAT), ..cfg };
            let block = Block { request: [0x0d; 32], submitter: sub, submitter_sig: submitter_proof(&seed, &sid) }.to_bytes();
            match seat.admit(&Admission { cfg: &c, sid: &sid, prover_key: &[7; 32], seat_key: LINK, proof: &block }) {
                Ok((mut h, _)) => {
                    match h.endorse(&message_for(seed[0], &[0x0d; 32], &sub, pqtlsn_mpc::session::Engine::Authenticated), &records(), &MASKED) {
                        Ok(_) => endorsed += 1,
                        Err(MpcError::RefusedUntil { .. }) => panic!("a lone session is never refused at its endorsement"),
                        // The deadline leaves no slot to land in: no endorsement, no leaf.
                        Err(_) => {}
                    }
                }
                Err(Refusal { until: Some(until), .. }) => {
                    refused += 1;
                    // The griefer comes back exactly when told, at once.
                    *chain.slot.lock().unwrap() = until;
                }
                Err(r) => panic!("{r:?}"),
            }
        }
        assert_eq!((endorsed, before - key.remaining()), (bound, bound as u32), "one leaf per endorsement, at most the bound");
        assert!(refused >= bound - 1);
    }

    /// Round 3, reopen as the seat sees it. A request listing two seats is committed under the
    /// authenticated engine with the first seat's endorsement, and that seat does not release. Until
    /// `release_end` nothing acts; after it and before the deadline only `Reopen` does (`Settle`
    /// waits for the deadline): the request is OPEN for attempt 1 and that seat is struck.
    /// Then: the struck seat refuses at its hello and at its endorsement; its journaled session is
    /// owed nothing; the second seat's endorsement of attempt 0 (a large response, the longest
    /// commit window) is refused by the prover before it sends anything and by `Commit`, its
    /// window closed as every earlier attempt's is once `Reopen` may act;
    /// the second seat serves attempt 1 and releases. Under the asymmetric engine the same missing release
    /// reopens the request and strikes nobody.
    #[test]
    fn a_reopened_request_strikes_its_unreleasing_seat_and_takes_no_earlier_attempts_endorsement() {
        use crate::release_key::ReleaseJournal;
        use pqtlsn_mpc::session::Engine;
        const SEAT2: [u8; 32] = [0x5f; 32];
        let dir = std::env::temp_dir().join(format!("pqtlsn-reopen-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        std::fs::create_dir_all(&dir).unwrap();
        let path = ReleaseJournal::path_in(&dir, &SEAT);
        let (chain, seat) = seat_on_chain(jorts_seat());
        let journal = Arc::new(ReleaseJournal::open(&path, &chain.cluster.program_id, &SEAT).unwrap());
        let seat = ChainSeat { journal: Some(journal.clone()), ..seat };
        let key2 = Arc::new(crate::release_key::JortsSeat::new(crate::jorts::JortsKey::generate([0x34; 32], [2; 20], 10), None).unwrap());
        chain.add_seat(SEAT2, OWNER, key2.public_key(), key2.height(), LINK);
        chain.set_seats(ACCT, &[SEAT, SEAT2]);
        let seat2 = ChainSeat { address: SEAT2, release_key: key2.clone(), sessions: Sessions::default(), journal: None, ..seat.clone() };
        let at_seat = |seat: [u8; 32], seed: [u8; 32]| {
            let committer = Arc::new(FakeCommitter { chain: chain.clone(), submitter: solana_address(&seed) });
            ChainProver::new(chain.clone(), committer, seed, ACCT, seat)
        };
        let other = [0x66; 32];
        // Attempt 0: the second seat endorses a large response for another prover first (its
        // commit-by slot the longest window ahead), then the first seat's session commits.
        let full = || {
            let len = (1usize << 14) + 1 + 16;
            let mut r = vec![23, 3, 3, (len >> 8) as u8, len as u8];
            r.resize(5 + len, 0x5a);
            vec![r; 4]
        };
        let m_old = message_to(2, &ACCT, &solana_address(&other), &SEAT2, Engine::Authenticated);
        let old = seat2.hold_for(ACCT, solana_address(&other), LINK.to_vec()).endorse(&m_old, &full(), &MASKED).unwrap();
        let m = message_for(1, &ACCT, &submitter(), Engine::Authenticated);
        let mut withheld = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let bytes = withheld.endorse(&m, &records(), &MASKED).unwrap();
        prover(&chain, SUBMITTER_SEED).commit(&m, &bytes, &records(), &PAD, Some(&SALT)).unwrap();
        let commit_by = endorsed(&chain, &m, &records(), &bytes).commit_by;
        let end = request::release_end(commit_by);
        let reg = || Registration::read(&chain.account(&ACCT).unwrap().unwrap()).unwrap();
        // The seat does not release. Through `release_end` nothing acts; after it, before the deadline,
        // only `Reopen`.
        *chain.slot.lock().unwrap() = end;
        assert!(!chain.reopen(ACCT) && chain.settle(ACCT).is_none(), "the release window is the seat's");
        *chain.slot.lock().unwrap() = end + 1;
        assert_eq!(chain.settle(ACCT), None, "before the deadline Settle does not act on a commitment");
        assert!(chain.reopen(ACCT));
        let r = reg();
        assert_eq!((r.state, r.attempt, r.struck, r.seat, r.release_lock), (request::OPEN, 1, 0b01, [0; 32], [0; 32]));
        assert!(!chain.reopen(ACCT), "once");
        // The struck seat: refused at its hello and at its endorsement, its journal owes nothing.
        assert_eq!(check_registered(&*chain, &ACCT, &SEAT, &submitter()), Err(NotServable::Struck { request: ACCT, seat: SEAT }));
        assert!(seat.hold_for(ACCT, submitter(), LINK.to_vec()).endorse(&message(3), &records(), &MASKED).is_err());
        assert!(pending_releases(&*journal, &*chain).unwrap().is_empty(), "a reopened attempt's session is owed nothing");
        // The second seat's endorsement of attempt 0 commits nothing in attempt 1.
        let e_old = Endorsement {
            seat: SEAT2,
            statement_digest: statement_digest(&m_old).unwrap(),
            resp_commit: resp(&full()),
            ..endorsed(&chain, &m_old, &full(), &old)
        };
        // An earlier attempt's commit-by slot is never ahead once `Reopen` acts: it is at most the
        // longest commit window past a slot before the first `Commit`, the release end the
        // release window past that `Commit`'s commit-by slot.
        const _: () = assert!(request::MAX_COMMIT_WINDOW_SLOTS < request::RELEASE_WINDOW_SLOTS);
        assert!(e_old.commit_by <= end + 1, "the earlier attempt's window has closed too");
        let sig_old = pqtlsn_sol_wire::release::endorsement_parts(&old).unwrap();
        assert_eq!(
            check_endorsement(&*chain, &e_old, &sig_old),
            Err(MpcError::Refused("the endorsement is for another attempt of the request: it was reopened"))
        );
        assert!(check_endorsement(&*chain, &Endorsement { attempt: 1, ..e_old }, &sig_old).is_err(), "nor does it verify for attempt 1");
        let p_old = at_seat(SEAT2, other);
        assert!(p_old.commit(&m_old, &old, &full(), &PAD, Some(&SALT)).is_err(), "the prover refuses before it sends anything");
        assert!(chain.pending.lock().unwrap().len() == 1, "nothing posted");
        let s_old = Submission {
            request: ACCT,
            seat: SEAT2,
            statement: pqtlsn_mpc::quorum::signed_part(&m_old).unwrap().try_into().unwrap(),
            endorsement: old.as_slice().try_into().unwrap(),
            endorsed: e_old,
            records: &full(),
            opening: crate::commit::Opening::Posted { pad: PAD, salt: SALT },
        };
        assert_eq!(
            FakeCommitter { chain: chain.clone(), submitter: solana_address(&other) }.commit(&s_old),
            Err(MpcError::Refused("the program refused the commitment: LATE")),
            "and Commit refuses it: its commit-by slot has passed (the program checks that before the signature)"
        );
        // The second seat serves attempt 1 and releases.
        let m2 = message_to(4, &ACCT, &submitter(), &SEAT2, Engine::Authenticated);
        let mut hold2 = seat2.hold_for(ACCT, submitter(), LINK.to_vec());
        let b2 = hold2.endorse(&m2, &records(), &MASKED).unwrap();
        at_seat(SEAT2, SUBMITTER_SEED).commit(&m2, &b2, &records(), &PAD, Some(&SALT)).unwrap();
        hold2.committed(&m2).unwrap();
        hold2.release(&m2, &MASKED).unwrap();
        assert_eq!((reg().state, reg().attempt, reg().seat), (request::RELEASED, 1, SEAT2));
        // The asymmetric engine (a self-proving request, the submitter its requester): the same
        // missing release reopens, and strikes nobody.
        let (chain, seat) = seat_on_chain(jorts_seat());
        chain.register(ACCT, submitter(), DEADLINE, [0; 32]);
        chain.set_self_mode(ACCT);
        let m = message_for(1, &ACCT, &submitter(), Engine::Asymmetric);
        let bytes = seat.hold_for(ACCT, submitter(), LINK.to_vec()).endorse(&m, &records(), &MASKED).unwrap();
        prover(&chain, SUBMITTER_SEED).commit(&m, &bytes, &records(), &PAD, Some(&SALT)).unwrap();
        *chain.slot.lock().unwrap() = request::release_end(endorsed(&chain, &m, &records(), &bytes).commit_by) + 1;
        assert!(chain.reopen(ACCT));
        let r = Registration::read(&chain.account(&ACCT).unwrap().unwrap()).unwrap();
        assert_eq!((r.state, r.attempt, r.struck), (request::OPEN, 1, 0));
        assert!(check_registered(&*chain, &ACCT, &SEAT, &submitter()).is_ok(), "the seat serves the next attempt");
        drop(journal);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Round 3: the deadline, not `release_end`, ends a commitment's life when it comes first: a
    /// request whose seat does not release and whose release window ends at or past the deadline
    /// is not reopened and expires at `Settle`; and an OPEN request whose every listed seat is
    /// struck settles at once.
    #[test]
    fn reopen_and_settle_partition_the_slots_after_release_end() {
        use pqtlsn_mpc::session::Engine;
        let (chain, seat) = seat_on_chain(jorts_seat());
        let m = message_for(1, &ACCT, &submitter(), Engine::Authenticated);
        let bytes = seat.hold_for(ACCT, submitter(), LINK.to_vec()).endorse(&m, &records(), &MASKED).unwrap();
        prover(&chain, SUBMITTER_SEED).commit(&m, &bytes, &records(), &PAD, Some(&SALT)).unwrap();
        let end = request::release_end(endorsed(&chain, &m, &records(), &bytes).commit_by);
        // The deadline falls inside the release window: at every slot at most one of the two acts.
        chain.edit(&ACCT, |b| b[request::DEADLINE_SLOT..request::DEADLINE_SLOT + 8].copy_from_slice(&(end - 10).to_le_bytes()));
        for slot in [end - 10, end, end + 1, end + 2] {
            *chain.slot.lock().unwrap() = slot;
            assert!(!chain.reopen(ACCT), "slot {slot}: the deadline has come");
        }
        *chain.slot.lock().unwrap() = end;
        assert_eq!(chain.settle(ACCT), None, "the release window is still the seat's");
        *chain.slot.lock().unwrap() = end + 1;
        assert_eq!(chain.settle(ACCT), Some(request::EXPIRED));
        let r = Registration::read(&chain.account(&ACCT).unwrap().unwrap()).unwrap();
        let code = u32::from_le_bytes(chain.account(&ACCT).unwrap().unwrap()[request::RESULT_CODE..request::RESULT_CODE + 4].try_into().unwrap());
        assert_eq!((r.settled, code), (true, request::EXPIRED_UNRELEASED_BY_SEAT));
        // Every listed seat struck: the open request settles before its deadline.
        let (chain, _) = seat_on_chain(jorts_seat());
        assert_eq!(chain.settle(ACCT), None);
        chain.edit(&ACCT, |b| b[request::STRUCK] = 0b1);
        assert_eq!(chain.settle(ACCT), Some(request::EXPIRED));
    }

    /// A stock seat ([`Floors::SEAT`]) prices a pool request by its template's size at its hello:
    /// a 12 kB template offered the fee a client offers for a 1 kB one is refused before any work,
    /// and the fee the client offers for 12 kB is taken. Both requests are checked, as a pool
    /// request is by default.
    #[test]
    fn a_stock_seat_refuses_a_twelve_kilobyte_template_at_the_one_kilobyte_fee() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::release::{Admission, DeferredSeat};
        use pqtlsn_mpc::session::{Config, Mode, ResponseCheck};
        use pqtlsn_sol_wire::context::Admission as Block;
        let (chain, seat) = seat_on_chain(jorts_seat());
        let seat = ChainSeat { fees: Floors::SEAT, ..seat };
        let seed = [5u8; 32];
        let me = solana_address(&seed);
        let mut cfg = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        runs_registered(&mut cfg);
        cfg.release = pqtlsn_wire::table::Release::Deferred;
        cfg.response_check = ResponseCheck::Tags;
        cfg.max_request_len = pqtlsn_wire::records::MAX_REQUEST_RECORD;
        let sid = [0x51; 32];
        let admit = |request: [u8; 32]| {
            let block = Block { request, submitter: me, submitter_sig: submitter_proof(&seed, &sid) }.to_bytes();
            let c = Config { context: session_context(&chain.cluster, &request, &me, &SEAT), ..cfg };
            seat.admit(&Admission { cfg: &c, sid: &sid, prover_key: &[7; 32], seat_key: LINK, proof: &block }).map(|_| ()).map_err(|v| v.verdict.name)
        };
        let fee_for = |template_len| {
            Floors::SEAT
                .floor(Asked {
                    template_len,
                    checked: true,
                    requests: 1,
                    max_records: request::LARGEST_RECORDS,
                    max_bytes: request::MAX_BUFFER,
                    suite: request::SUITE_CHACHA20_POLY1305,
                })
                .total
        };
        chain.register([9; 32], [1; 32], 1_000, [0; 32]);
        chain.set_check([9; 32], request::CHECK_TAGS);
        chain.set_template_len([9; 32], 12_296);
        chain.set_seat_fee([9; 32], fee_for(1_000));
        assert_eq!(admit([9; 32]), Err("seat fee too low"), "12 kB at the 1 kB fee");
        chain.set_seat_fee([9; 32], fee_for(12_296) - 1);
        assert_eq!(admit([9; 32]), Err("seat fee too low"), "a base unit short");
        chain.set_seat_fee([9; 32], fee_for(12_296));
        assert_eq!(admit([9; 32]), Ok(()), "the fee for 12 kB");
    }

    /// R10: the seat fee a request pays covers the floor its count and declared limits imply, or the
    /// session is refused at the hello. A checked batch of four requests declaring 14 records and
    /// 16 KiB pays the stock floor's request and response terms; a base unit less is refused, and
    /// the same fee for the same batch declaring the largest limits (none declared, R11) is too.
    /// The control: the same fee for the batch it prices is admitted.
    #[test]
    fn a_fee_below_the_limits_floor_is_refused_at_the_hello() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::release::{Admission, DeferredSeat};
        use pqtlsn_mpc::session::{Config, Mode, ResponseCheck};
        use pqtlsn_sol_wire::context::Admission as Block;
        let (chain, seat) = seat_on_chain(jorts_seat());
        let seat = ChainSeat { fees: Floors::SEAT, ..seat };
        let seed = [5u8; 32];
        let me = solana_address(&seed);
        let sid = [0x51; 32];
        let admit = |request: [u8; 32]| {
            let mut c = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
            c.release = pqtlsn_wire::table::Release::Deferred;
            c.response_check = ResponseCheck::Tags;
            c.context = session_context(&chain.cluster, &request, &me, &SEAT);
            chain.configure(&request, &mut c);
            let block = Block { request, submitter: me, submitter_sig: submitter_proof(&seed, &sid) }.to_bytes();
            seat.admit(&Admission { cfg: &c, sid: &sid, prover_key: &[7; 32], seat_key: LINK, proof: &block }).map(|_| ()).map_err(|v| v.verdict.name)
        };
        let floor = |max_records, max_bytes| {
            Floors::SEAT
                .floor(Asked { template_len: 0, checked: true, requests: 4, max_records, max_bytes, suite: request::SUITE_CHACHA20_POLY1305 })
                .total
        };
        let fee = floor(14, 16 * 1024);
        assert!(fee > Floors::SEAT.floor(Asked::plain(true)).total, "the batch and its limits are priced above one plain request");
        chain.register([9; 32], [1; 32], 1_000, [0; 32]);
        chain.set_check([9; 32], request::CHECK_TAGS);
        chain.set_limits([9; 32], 4, 14, 16 * 1024);
        chain.set_seat_fee([9; 32], fee - 1);
        assert_eq!(admit([9; 32]), Err("seat fee too low"), "a base unit below the batch's floor");
        chain.set_seat_fee([9; 32], fee);
        assert_eq!(admit([9; 32]), Ok(()), "the floor of four requests, 14 records and 16 KiB");
        chain.set_limits([9; 32], 4, request::LARGEST_RECORDS, request::MAX_BUFFER);
        assert!(floor(request::LARGEST_RECORDS, request::MAX_BUFFER) > fee);
        assert_eq!(admit([9; 32]), Err("seat fee too low"), "no limit declared: priced as the largest");
    }

    /// The seat holds a session to the request's count and limits: at the hello for a session
    /// bound there (another record limit, byte limit, count or relay ceiling is refused before
    /// any work), and at the binding ([`SeatHold::request`]) for every session, where the count
    /// of request records the session will make must be the request's. The control: the
    /// configured session is admitted and bound.
    #[test]
    fn a_session_runs_the_requests_count_and_limits_or_is_refused() {
        use pqtlsn_crypto::tls13::{CipherSuite, NamedGroup};
        use pqtlsn_mpc::release::{Admission, DeferredProver, DeferredSeat};
        use pqtlsn_mpc::session::{Config, Mode};
        use pqtlsn_sol_wire::context::Admission as Block;
        let (chain, seat) = seat_on_chain(jorts_seat());
        let seed = [5u8; 32];
        let me = solana_address(&seed);
        let sid = [0x51; 32];
        chain.register([9; 32], [1; 32], 1_000, [0x44; 32]);
        chain.set_limits([9; 32], 4, 14, 16 * 1024);
        let mut good = Config::new(NamedGroup::X25519MlKem768, CipherSuite::ChaCha20Poly1305Sha256, Mode::TwoParty);
        good.release = pqtlsn_wire::table::Release::Deferred;
        good.context = session_context(&chain.cluster, &[9; 32], &me, &SEAT);
        chain.configure(&[9; 32], &mut good);
        assert_eq!((good.requests, good.max_response_records, good.max_response_bytes), (4, 14, 16 * 1024));
        let block = Block { request: [9; 32], submitter: me, submitter_sig: submitter_proof(&seed, &sid) }.to_bytes();
        let admit = |c: Config| seat.admit(&Admission { cfg: &c, sid: &sid, prover_key: &[7; 32], seat_key: LINK, proof: &block }).map(|(h, _)| h);
        for (c, what) in [
            (Config { max_response_records: 15, ..good }, "another record limit"),
            (Config { max_response_bytes: 16 * 1024 + 1, ..good }, "another byte limit"),
            (Config { requests: 3, ..good }, "another count"),
            (Config { max_response_len: good.max_response_len + 1, ..good }, "more relay memory than the limits need"),
            (Config { max_response_records: u32::MAX, max_response_bytes: u32::MAX, ..good }, "no limit"),
        ] {
            assert_eq!(admit(c).err().map(|v| v.verdict.name), Some("limits not the request's"), "{what}");
        }
        let mut hold = admit(good).expect("the configured session");
        assert!(hold.request(&good, &[0x44; 32], 3).is_err(), "three request records for a list of four");
        assert!(hold.request(&good, &[0x44; 32], 5).is_err(), "five");
        assert!(hold.request(&Config { max_response_bytes: 1, ..good }, &[0x44; 32], 4).is_err(), "limits changed at the binding");
        // The request stage reads nothing from the chain, on either side: it runs after the TLS
        // handshake, inside the server's wait for the request (devnet run 11: a finalized read
        // behind a public RPC's 429 backoff held the stage 10 s, and the server closed). With the
        // account unreadable after the admissions, both still decide from what they read there.
        let committer = Arc::new(FakeCommitter { chain: chain.clone(), submitter: me });
        let prover = ChainProver::new(chain.clone(), committer, seed, [9; 32], SEAT);
        prover.admission(&good, &sid).expect("the prover's admission");
        chain.accounts.lock().unwrap().remove(&[9; 32]);
        hold.request(&good, &[0x44; 32], 4).expect("the list of four under its limits");
        prover.request(&good, &[0x44; 32], 4).expect("the prover's check, from its admission's read");
        assert!(prover.request(&good, &[0x45; 32], 4).is_err(), "another template, refused all the same");
    }

    /// A request under the response check needs the larger of the seat's two minimums; one
    /// without, the plain minimum; and either, the per-kB floor for each started KiB of its
    /// template.
    #[test]
    fn a_checked_request_needs_the_checked_seat_fee() {
        let f = |base, checked, per_kb| Floors {
            base,
            per_kb,
            by_suite: [pqtlsn_sol_wire::fees::SuiteFloors { checked, per_response_record: 0, per_response_kb: 0 }; 2],
            ..Floors::NONE
        };
        let mut a = vec![0u8; request::HEAD_LEN];
        a[..8].copy_from_slice(&request::MAGIC);
        a[request::SEAT_FEE..request::SEAT_FEE + 8].copy_from_slice(&50u64.to_le_bytes());
        let plain = Registration::read(&a).unwrap();
        a[request::CHECK] = request::CHECK_TAGS;
        let checked = Registration::read(&a).unwrap();
        assert!(check_seat_fee(&plain, &f(50, 80, 0)).is_ok(), "unchecked: the plain minimum");
        assert!(check_seat_fee(&plain, &f(51, 0, 0)).is_err());
        assert!(check_seat_fee(&checked, &f(50, 80, 0)).is_err(), "checked: the checked minimum");
        assert!(check_seat_fee(&checked, &f(50, 50, 0)).is_ok());
        assert!(check_seat_fee(&checked, &f(60, 0, 0)).is_err(), "never below the plain minimum");
        // Round 3: each started KiB of the template adds the per-kB floor, to either minimum.
        a[request::CHECK] = 0;
        for (len, fee, ok) in
            [(1u16, 50, false), (1, 60, true), (1024, 60, true), (1025, 60, false), (1025, 70, true), (12_288, 170, true), (12_288, 169, false)]
        {
            a[request::TEMPLATE_LEN..request::TEMPLATE_LEN + 2].copy_from_slice(&len.to_le_bytes());
            a[request::SEAT_FEE..request::SEAT_FEE + 8].copy_from_slice(&(fee as u64).to_le_bytes());
            assert_eq!(check_seat_fee(&Registration::read(&a).unwrap(), &f(50, 0, 10)).is_ok(), ok, "{len} bytes, fee {fee}");
        }
        a[request::CHECK] = request::CHECK_TAGS;
        a[request::SEAT_FEE..request::SEAT_FEE + 8].copy_from_slice(&170u64.to_le_bytes());
        assert!(check_seat_fee(&Registration::read(&a).unwrap(), &f(50, 160, 10)).is_err(), "checked: 160 + 12 KiB at 10");
        assert!(check_seat_fee(&Registration::read(&a).unwrap(), &f(50, 50, 10)).is_ok());
    }

    /// System read F10 under the declared limit: what `Commit` takes, which a chain seat and prover
    /// admit before the response check works on it. Against a request's limits (here 3 records and
    /// 40,000 bytes) records within both are taken; records ending at the one that crosses a limit
    /// are taken (`Crossed`: the over-limit stream an honest prover commits); a record after the
    /// crossing one is refused (`Past`), as is a record that is not application data.
    #[test]
    fn a_response_is_admissible_through_the_record_that_crosses_the_limit() {
        let full = |ty: u8| {
            let len = (1usize << 14) + 1 + 16;
            let mut r = vec![ty, 3, 3, (len >> 8) as u8, len as u8];
            r.resize(5 + len, 0x5a);
            r
        };
        let small = {
            let mut r = vec![23, 3, 3, 0, 17];
            r.resize(22, 0x5a);
            r
        };
        let mut a = vec![0u8; request::HEAD_LEN];
        a[..8].copy_from_slice(&request::MAGIC);
        a[request::N_REQUESTS] = 1;
        a[request::MAX_RESPONSE_RECORDS..request::MAX_RESPONSE_RECORDS + 2].copy_from_slice(&3u16.to_le_bytes());
        a[request::MAX_RESPONSE_BYTES..request::MAX_RESPONSE_BYTES + 4].copy_from_slice(&40_000u32.to_le_bytes());
        let r = Registration::read(&a).unwrap();
        assert!(r.sealable(&vec![small.clone(); 3]), "three small records: within both limits");
        assert!(r.sealable(&vec![small.clone(); 4]), "a fourth record crosses the record limit and ends the list");
        assert!(!r.sealable(&vec![small.clone(); 5]), "a record past the crossing one");
        assert!(r.sealable(&vec![full(23); 2]), "two full records: 32,812 bytes, within");
        assert!(r.sealable(&vec![full(23); 3]), "a third full record crosses 40,000 bytes and ends the list");
        assert!(!r.sealable(&[full(23), full(23), full(23), small.clone()]), "a record after the byte crossing");
        assert!(!r.sealable(&[full(22)]), "not application data");
        // The largest limits (a request that declares none) take the largest buffer and one record.
        a[request::MAX_RESPONSE_RECORDS..request::MAX_RESPONSE_RECORDS + 2].copy_from_slice(&request::LARGEST_RECORDS.to_le_bytes());
        a[request::MAX_RESPONSE_BYTES..request::MAX_RESPONSE_BYTES + 4].copy_from_slice(&request::MAX_BUFFER.to_le_bytes());
        let r = Registration::read(&a).unwrap();
        assert!(r.sealable(&vec![full(23); 5]) && !r.sealable(&vec![full(23); 6]), "four fit, a fifth crosses, a sixth is past");
    }

    #[test]
    fn registration_and_commitment_rules() {
        let chain = FakeChain::default();
        *chain.slot.lock().unwrap() = 100;
        chain.add_seat(SEAT, OWNER, [5; 40], 10, LINK);
        let (acct, sub) = ([1; 32], [2; 32]);
        // Each refusal names its cause: an account not yet finalized is not an account of another
        // layout.
        let why = |a: &[u8; 32]| check_registered(&chain, a, &SEAT, &sub).unwrap_err();
        assert_eq!(why(&acct), NotServable::Absent { request: acct });
        assert!(why(&acct).to_string().ends_with("no account at finalized commitment yet (not created, closed, or not yet finalized)"));
        chain.accounts.lock().unwrap().insert([4; 32], vec![0; 64]);
        assert_eq!(why(&[4; 32]), NotServable::Layout { request: [4; 32] });
        chain.register(acct, [3; 32], 200, [0; 32]);
        assert!(check_registered(&chain, &acct, &SEAT, &sub).is_ok());
        assert_eq!(check_registered(&chain, &acct, &[0x77; 32], &sub), Err(NotServable::NotListed { request: acct, seat: [0x77; 32] }));
        chain.register([3; 32], [3; 32], 100, [0; 32]);
        assert_eq!(why(&[3; 32]), NotServable::PastDeadline { request: [3; 32], deadline: 100, slot: 100 });
        chain.set_state([3; 32], request::FULFILLED);
        assert!(why(&[3; 32]).to_string().ends_with("is FULFILLED: a session runs only for an OPEN request"));
        let fast = Duration::from_millis(1);
        let e = Endorsement {
            program_id: chain.cluster.program_id,
            request: acct,
            instance: 100,
            attempt: 0,
            seat: SEAT,
            statement_digest: [7; 32],
            resp_commit: [5; 32],
            lock: [6; 32],
            commit_by: 150,
        };
        // A8: posted but never finalized: nothing to release for, once the commit-by slot passed.
        *chain.never_finalize.lock().unwrap() = true;
        assert!(chain.post_commitment(&e, &sub, 1, &[0; 32]));
        *chain.slot.lock().unwrap() = 150;
        assert!(wait_committed(&chain, &e, fast).is_err());
        *chain.slot.lock().unwrap() = 100;
        *chain.never_finalize.lock().unwrap() = false;
        // Only strictly before the commit-by slot, for this instance, the commit-by slot at most
        // the deadline.
        assert!(!chain.post_commitment(&Endorsement { commit_by: 100, ..e }, &sub, 1, &[0; 32]), "at the commit-by slot");
        assert!(!chain.post_commitment(&Endorsement { commit_by: 201, ..e }, &sub, 1, &[0; 32]), "past the deadline");
        assert!(!chain.post_commitment(&Endorsement { instance: 99, ..e }, &sub, 1, &[0; 32]), "another instance");
        assert!(chain.post_commitment(&e, &sub, 1, &[0; 32]));
        assert_eq!(wait_committed(&chain, &e, fast).map(|r| (r.instance, r.commit_by)), Ok((100, 150)));
        // The first commitment is the request's only one.
        assert!(!chain.post_commitment(&Endorsement { statement_digest: [8; 32], ..e }, &sub, 1, &[0; 32]));
        // Another statement than the seat's own: another session won, at once.
        let other = Endorsement { statement_digest: [8; 32], ..e };
        assert_eq!(wait_committed(&chain, &other, fast), Err(MpcError::Refused(OTHER_COMMITMENT)));
    }

    /// A release journal in a fresh directory for seat [`SEAT`] of `chain`'s program.
    fn journal_on(chain: &FakeChain, name: &str) -> (std::path::PathBuf, Arc<ReleaseJournal>) {
        let dir = std::env::temp_dir().join(format!("pqtlsn-{name}-{}-{:x}", std::process::id(), pqtlsn_crypto::rng::os_seed()[0]));
        std::fs::create_dir_all(&dir).unwrap();
        let journal = Arc::new(ReleaseJournal::open(&ReleaseJournal::path_in(&dir, &SEAT), &chain.cluster.program_id, &SEAT).unwrap());
        (dir, journal)
    }

    /// GLM R1 (b): a hold that ended while the chain could not be read (every read failing longer
    /// than its backstop) posted nothing; its journaled token is released by the next recovery
    /// pass once reads return, inside the window. While the hold lives, a pass leaves the session
    /// to it; a pass that owes a release claims it, so a second pass does not post it again; once
    /// the release landed, the line is dropped.
    #[test]
    fn a_hold_dropped_during_an_outage_is_released_when_reads_return() {
        use pqtlsn_mpc::session::Engine;
        let (chain, seat) = seat_on_chain(jorts_seat());
        let (dir, journal) = journal_on(&chain, "outage");
        let flaky = Arc::new(Flaky { chain: chain.clone(), fail: Mutex::new(0), absent: Mutex::new(0) });
        let seat = ChainSeat { view: flaky.clone(), journal: Some(journal.clone()), ..seat };
        let m = message_for(1, &ACCT, &submitter(), Engine::Authenticated);
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        hold.backstop = Duration::from_millis(30);
        let bytes = hold.endorse(&m, &records(), &MASKED).unwrap();
        prover(&chain, SUBMITTER_SEED).commit(&m, &bytes, &records(), &PAD, Some(&SALT)).unwrap();
        let pass = recover(&journal, &*chain).unwrap();
        assert!(pass.owed.is_empty() && pass.forgotten == 0, "the live hold's session is the hold's");
        // The outage outlasts the hold's backstop: the hold ends having posted nothing.
        *flaky.fail.lock().unwrap() = usize::MAX;
        assert!(hold.committed(&m).is_err());
        drop(hold);
        assert!(chain.releases.lock().unwrap().is_empty());
        assert!(recover(&journal, &*flaky).is_err(), "nothing is learned, or dropped, while reads fail");
        assert_eq!(journal.entries().len(), 1);
        // Reads return inside the window: the next pass owes it, claimed.
        *flaky.fail.lock().unwrap() = 0;
        let pass = recover(&journal, &*flaky).unwrap();
        assert_eq!(pass.owed.len(), 1);
        let again = recover(&journal, &*flaky).unwrap();
        assert!(again.owed.is_empty() && again.forgotten == 0, "claimed: not posted twice at once");
        for (p, _) in &pass.owed {
            release_pending(p, &*flaky, &*chain, Duration::from_millis(1)).unwrap();
        }
        drop(pass);
        let posted = chain.releases.lock().unwrap().clone();
        assert_eq!(posted.len(), 1);
        assert_eq!(
            pqtlsn_sol_wire::release::lock(&pqtlsn_crypto::keccak::Keccak256, &posted[0].2),
            *pqtlsn_sol_wire::release::endorsement_parts(&bytes).unwrap().lock
        );
        let pass = recover(&journal, &*chain).unwrap();
        assert_eq!((pass.owed.len(), pass.forgotten), (0, 1), "released: the line is dropped");
        drop(journal);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// GLM R3: the hold's own bound is the chain's. While the chain answers, a wait for the
    /// commitment outlives any wall-clock span (here ten backstops of stalled slots before the
    /// commit-by slot) and a commitment then is released; the posting likewise keeps posting
    /// while the window is open. Only a run of failed reads as long as the backstop ends either.
    #[test]
    fn the_hold_is_bounded_by_the_chain_and_the_clock_only_backstops_an_unread_chain() {
        let (chain, seat) = seat_on_chain(jorts_seat());
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        hold.backstop = Duration::from_millis(20);
        let m = message(1);
        let bytes = hold.endorse(&m, &records(), &MASKED).unwrap();
        let e = endorsed(&chain, &m, &records(), &bytes);
        *chain.slot.lock().unwrap() = e.commit_by - 1;
        let waiting = {
            let m = m.clone();
            std::thread::spawn(move || hold.committed(&m).and_then(|()| hold.release(&m, &MASKED)))
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(!waiting.is_finished(), "slow slots: the chain has not ended the wait, and nothing else does");
        commit_at_the_tip(&chain, &m, &bytes).unwrap();
        waiting.join().unwrap().unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 1);
        // The posting: every post fails for ten backstops while the slot stays in the window; the
        // release still lands when a post does.
        let (chain, seat) = seat_on_chain(jorts_seat());
        let mut hold = seat.hold_for(ACCT, submitter(), LINK.to_vec());
        let bytes = hold.endorse(&m, &records(), &MASKED).unwrap();
        prover(&chain, SUBMITTER_SEED).commit(&m, &bytes, &records(), &PAD, Some(&SALT)).unwrap();
        let reg = wait_committed(&*chain, &endorsed(&chain, &m, &records(), &bytes), Duration::from_millis(1)).unwrap();
        let commitments = chain.pending.lock().unwrap().len();
        assert_eq!(commitments, 1);
        let start = Instant::now();
        let held = hold.token.as_ref().unwrap().clone();
        let post = || {
            if start.elapsed() < Duration::from_millis(200) {
                Err(MpcError::Protocol("posting the release"))
            } else {
                chain.release(&ACCT, &MASKED, &held)
            }
        };
        let fast = Duration::from_millis(1);
        post_until_seen_with(
            &*chain,
            &post,
            &ACCT,
            (reg.instance, reg.attempt),
            request::release_end(reg.commit_by),
            fast,
            fast,
            Duration::from_millis(20),
        )
        .unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 1);
        // A run of failed reads as long as the backstop ends it, with nothing posted.
        let (chain, _) = seat_on_chain(jorts_seat());
        let dead = Flaky { chain: chain.clone(), fail: Mutex::new(usize::MAX), absent: Mutex::new(0) };
        let posts = AtomicUsize::new(0);
        let count = || {
            posts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        assert!(post_until_seen_with(&dead, &count, &ACCT, (START, 0), START + 1_000, fast, fast, Duration::from_millis(20)).is_err());
        assert_eq!(posts.load(Ordering::SeqCst), 0);
    }

    /// GLM R1 (c): waits for a commitment poll together at one rate. Twenty-four endorsed sessions
    /// whose provers never commit read the chain about as often as [`WAIT_ROUNDS_PER_POLL`] would,
    /// not twenty-four times as often; a commitment for one of them is still seen and released.
    #[test]
    fn waiting_holds_poll_at_one_rate_together() {
        use pqtlsn_mpc::session::Engine;
        struct Counting {
            chain: Arc<FakeChain>,
            reads: AtomicUsize,
        }
        impl ChainView for Counting {
            fn cluster(&self) -> Cluster {
                self.chain.cluster
            }
            fn account(&self, address: &[u8; 32]) -> Result<Option<Vec<u8>>> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.chain.account(address)
            }
            fn owner(&self, address: &[u8; 32]) -> Result<Option<[u8; 32]>> {
                self.chain.owner(address)
            }
            fn slot(&self) -> Result<u64> {
                self.chain.slot()
            }
        }
        const N: u8 = 24;
        let poll = Duration::from_millis(5);
        let (chain, seat) = seat_on_chain(jorts_seat());
        let counting = Arc::new(Counting { chain: chain.clone(), reads: AtomicUsize::new(0) });
        let seat = ChainSeat { view: counting.clone(), poll, ..seat };
        let mut sessions = Vec::new();
        for i in 0..N {
            let request = [0x40 + i; 32];
            chain.register(request, solana_address(&REQUESTER_SEED), DEADLINE, [0; 32]);
            let m = message_for(i, &request, &submitter(), Engine::Authenticated);
            let mut hold = seat.hold_for(request, submitter(), LINK.to_vec());
            let bytes = hold.endorse(&m, &records(), &MASKED).unwrap();
            let waiting = {
                let m = m.clone();
                std::thread::spawn(move || hold.committed(&m).and_then(|()| hold.release(&m, &MASKED)))
            };
            sessions.push((request, m, bytes, waiting));
        }
        std::thread::sleep(Duration::from_millis(50));
        let before = counting.reads.load(Ordering::SeqCst);
        let span = Duration::from_millis(400);
        std::thread::sleep(span);
        let reads = counting.reads.load(Ordering::SeqCst) - before;
        let alone = usize::from(N) * (span.as_millis() / poll.as_millis()) as usize;
        assert!(reads * 3 < alone, "{reads} account reads in {span:?}; each waiting alone would make {alone}");
        // One prover commits: its hold sees it and releases.
        let (request, m, bytes, waiting) = sessions.remove(0);
        ChainProver { request, ..prover(&chain, SUBMITTER_SEED) }.commit(&m, &bytes, &records(), &PAD, Some(&SALT)).unwrap();
        waiting.join().unwrap().unwrap();
        assert_eq!(chain.releases.lock().unwrap().len(), 1);
        // The others' commit-by slot passes: every wait ends.
        *chain.slot.lock().unwrap() = endorsed(&chain, &m, &records(), &bytes).commit_by;
        for (_, _, _, waiting) in sessions {
            assert!(waiting.join().unwrap().is_err());
        }
    }

    /// Kimi F3 / GLM R5: the release journal keeps a session's token and masked secret only while
    /// something can still release it. A pass drops the line of a session released, never
    /// committed by its commit-by slot, released after its pass owed it, or reopened; it keeps a
    /// session a live hold holds (even past its commit-by slot) until the hold drops. The file is
    /// rewritten without them, owner-only, and reads back as what is kept.
    #[test]
    fn the_release_journal_forgets_what_can_no_longer_be_released() {
        use pqtlsn_mpc::session::Engine;
        let (chain, seat) = seat_on_chain(jorts_seat());
        let (dir, journal) = journal_on(&chain, "forget");
        let seat = ChainSeat { journal: Some(journal.clone()), ..seat };
        // Five sessions on five requests: 0 released by its hold, 1 committed and unreleased (reopened
        // later), 2 never committed, 3 committed and released from a recovery pass, 4 a live hold.
        let requests: Vec<[u8; 32]> = (0..5u8).map(|i| [0x60 + i; 32]).collect();
        let mut holds = Vec::new();
        let mut lock_of = Vec::new();
        for (i, r) in requests.iter().enumerate() {
            chain.register(*r, solana_address(&REQUESTER_SEED), DEADLINE, [0; 32]);
            let m = message_for(i as u8, r, &submitter(), Engine::Authenticated);
            let mut hold = seat.hold_for(*r, submitter(), LINK.to_vec());
            let bytes = hold.endorse(&m, &records(), &MASKED).unwrap();
            lock_of.push(*pqtlsn_sol_wire::release::endorsement_parts(&bytes).unwrap().lock);
            if [0, 1, 3].contains(&i) {
                ChainProver { request: *r, ..prover(&chain, SUBMITTER_SEED) }.commit(&m, &bytes, &records(), &PAD, Some(&SALT)).unwrap();
            }
            holds.push((hold, m));
        }
        let commit_by = START + commit_window(22);
        let mut holds = holds.into_iter();
        let (mut h0, m0) = holds.next().unwrap();
        h0.committed(&m0).unwrap();
        h0.release(&m0, &MASKED).unwrap();
        let live = holds.nth(3).unwrap();
        drop((h0, holds));
        let kept = |j: &ReleaseJournal| j.entries().iter().map(|e| e.endorsement.lock).collect::<Vec<_>>();
        assert_eq!(kept(&journal).len(), 5);
        // Past the commit-by slot: 0 (released) and 2 (never committed) dropped; 1 and 3 owed; 4 the hold's.
        *chain.slot.lock().unwrap() = commit_by;
        let pass = recover(&journal, &*chain).unwrap();
        let mut owed: Vec<_> = pass.owed.iter().map(|(p, _)| p.endorsement.request).collect();
        owed.sort_unstable();
        assert_eq!((owed, pass.forgotten), (vec![requests[1], requests[3]], 2));
        assert_eq!(kept(&journal), vec![lock_of[1], lock_of[3], lock_of[4]]);
        let path = ReleaseJournal::path_in(&dir, &SEAT);
        let text = journal.read_text().unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), text.len() as u64, "the rewritten file is at path");
        assert_eq!(parse_journal_locks(&text, &chain.cluster.program_id), vec![lock_of[1], lock_of[3], lock_of[4]], "the file is what is kept");
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions()) & 0o777, 0o600);
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        assert_eq!(pqtlsn_private_file::others_may_read(&path).unwrap(), None);
        let three = pass.owed.into_iter().find(|(p, _)| p.endorsement.request == requests[3]).unwrap();
        release_pending(&three.0, &*chain, &*chain, Duration::from_millis(1)).unwrap();
        drop(three);
        // After the release window, request 1 is reopened (its seat struck): 1 and 3 dropped, 4 kept.
        *chain.slot.lock().unwrap() = request::release_end(commit_by) + 1;
        assert!(chain.reopen(requests[1]));
        let pass = recover(&journal, &*chain).unwrap();
        assert_eq!((pass.owed.len(), pass.forgotten), (0, 2));
        assert_eq!(kept(&journal), vec![lock_of[4]]);
        // The hold drops: nothing can release it any more.
        drop(live);
        assert_eq!(recover(&journal, &*chain).unwrap().forgotten, 1);
        assert!(journal.entries().is_empty());
        // A journal reopened after the passes reads back as kept, and takes new lines.
        drop((journal, seat));
        assert_eq!(parse_journal_locks(&std::fs::read_to_string(&path).unwrap(), &chain.cluster.program_id), Vec::<[u8; 32]>::new());
        let journal = ReleaseJournal::open(&path, &chain.cluster.program_id, &SEAT).unwrap();
        assert!(journal.entries().is_empty());
        drop(journal);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The release locks a journal's text holds, in order.
    fn parse_journal_locks(text: &str, program: &[u8; 32]) -> Vec<[u8; 32]> {
        crate::release_key::parse_journal(text, program).unwrap().1.iter().map(|j| j.endorsement.lock).collect()
    }
}
