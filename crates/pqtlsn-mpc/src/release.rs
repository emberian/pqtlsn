//! The seam between a session and the application that defers its release.
//!
//! Under [`pqtlsn_wire::table::Release::Relayed`] the seats sign the statement and hand their
//! shares to the prover ([`crate::quorum`]); nothing here is used. Under deferred release
//! ([`pqtlsn_wire::table::Release::Deferred`], the statement's kind 2) an application fixes the
//! response commitment somewhere the seat can read it, and the seat releases its share there
//! instead: the notary knows that only as three hooks, which this module names. A seat holds a [`DeferredSeat`] (one per seat process:
//! [`crate::remote::NotaryLimits::deferred`], or [`crate::session::SessionParty::set_deferred_seat`]
//! in process); the prover holds a [`DeferredProver`]. A deferred session without the one its
//! side needs is refused before any work.
//!
//! The hooks are handed the statement message ([`crate::quorum::SignedMessage`]: the statement
//! and the preimage of its digests), the bytes a seat signs. What the application fixes and
//! releases for is its [`crate::quorum::statement_digest`]; its signed part
//! ([`crate::quorum::signed_part`]) is the statement itself. The statement binds the application
//! only through [`Config::context`], 32 bytes the session signs and never interprets: an
//! application that needs more of itself in the signature hashes it into the context.
//!
//! [`Ledger`] is an application that fixes commitments and holds releases in memory: the seam's
//! reference behaviour, which the session tests run against.

use crate::error::{MpcError, Result};
use crate::session::Config;
use pqtlsn_crypto::keccak::sha3_256;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A refusal: the verdict's name as the hello sends it, and the reason both sides print.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub name: &'static str,
    pub why: &'static str,
}

/// The refusal of a deferred session by a side that holds no rule for it.
pub const NOT_SERVED: Verdict =
    Verdict { name: "deferred release not served", why: "the notary holds no application rule for deferred release, so it cannot release that way" };

/// The largest admission block a prover sends ([`DeferredProver::admission`]).
pub const MAX_ADMISSION: usize = 256;

/// What a seat is shown before it works for a deferred session.
#[derive(Clone, Copy, Debug)]
pub struct Admission<'a> {
    /// `cfg.context`: 32 bytes the session signs and never interprets.
    pub cfg: &'a Config,
    /// The hello's session id, or [`crate::session::Binding::session_id`] at a bind.
    pub sid: &'a [u8; 32],
    /// SHA3-256 of the prover's ML-DSA-87 key, proved by its signature on `sid`.
    pub prover_key: &'a [u8; 32],
    /// This seat's ML-DSA-87 verification key.
    pub seat_key: &'a [u8],
    /// The block the prover's side sent for this session (at most [`MAX_ADMISSION`] bytes).
    pub proof: &'a [u8],
}

/// A seat's rule for deferred release. One per seat process.
pub trait DeferredSeat: Send + Sync {
    /// Before any OT, preprocessing or signature for the session. Called by the hello of a seat in
    /// another process once the prover signed `sid` and paid the puzzle, by
    /// [`crate::session::SessionParty::link`] for a seat in the prover's process, and by the bind
    /// of a prepared session. Returns the session's hold and the key its cost is charged to
    /// (`None`: the prover's ML-DSA key).
    fn admit(&self, a: &Admission<'_>) -> std::result::Result<(Box<dyn SeatHold>, Option<[u8; 32]>), Verdict>;
    /// Whether a prepared session (no context yet) is held for this prover key; `None`: no opinion.
    fn prepares_for(&self, prover_key: &[u8; 32]) -> Option<bool>;
    /// Every verdict [`Self::admit`] returns, for a prover's report of a seat's refusal.
    fn verdicts(&self) -> &'static [Verdict];
}

/// One admitted session at a seat, from admission to release.
pub trait SeatHold: Send {
    /// The request about to be encrypted: the last refusal before a record exists.
    fn request(&mut self, cfg: &Config, template: &[u8; 32]) -> Result<()>;
    /// Whether these response records could be committed at all (asked before the response check
    /// works on them).
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool;
    /// `message` is the statement message this seat computed itself and was asked to sign.
    /// Returns once the commitment to the response for exactly this statement is fixed where the
    /// application fixes it. Until it returns the seat opens no input and signs nothing.
    fn committed(&mut self, message: &[u8]) -> Result<()>;
    /// Release `masked` (`SATS_0 xor pad`, this seat's whole share) for the commitment
    /// [`Self::committed`] saw, for the statement message `message`. Returns once the application
    /// holds it. Called at most once, before the seat signs the statement.
    fn release(&mut self, message: &[u8], masked: &[u8]) -> Result<()>;
    /// The longest [`Self::committed`] waits.
    fn wait(&self) -> Duration;
}

/// The prover's side of a deferred release.
pub trait DeferredProver: Send + Sync {
    /// The block for the hello (or the bind) of session `sid`.
    fn admission(&self, cfg: &Config, sid: &[u8; 32]) -> Result<Vec<u8>>;
    /// The request about to be encrypted, as [`SeatHold::request`].
    fn request(&self, cfg: &Config, template: &[u8; 32]) -> Result<()>;
    /// As [`SeatHold::response_admissible`].
    fn response_admissible(&self, records: &[Vec<u8>]) -> bool;
    /// Fix the commitment to `records` for the statement message `message` and open the pad to
    /// it (`pad`, `salt` open the statement's pad commitment, [`crate::quorum::pad_commitment`]);
    /// return once the seat can see it.
    fn commit(&self, message: &[u8], records: &[Vec<u8>], pad: &[u8], salt: &[u8; 32]) -> Result<()>;
    /// The verdicts of the seats this prover's application admits at (as
    /// [`DeferredSeat::verdicts`]), for its report of a refusal.
    fn verdicts(&self) -> &'static [Verdict];
}

impl std::fmt::Debug for dyn DeferredSeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeferredSeat")
    }
}

/// An application that fixes commitments and holds releases in memory, per context: a context is
/// served once it is opened ([`Ledger::open`]); the prover commits once per context
/// ([`LedgerProver`]); the seat waits for the commitment of exactly its statement and releases
/// once, for that statement ([`LedgerSeat`]). The admission block is a digest of the context and
/// the session id ([`Ledger::admission`]), which the seat recomputes.
#[derive(Debug, Default)]
pub struct Ledger {
    state: Mutex<HashMap<[u8; 32], Entry>>,
    /// How long a seat waits for a commitment ([`SeatHold::wait`]).
    pub wait: Duration,
}

/// What a [`Ledger`] holds for one context.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// The statement message's digest ([`crate::quorum::statement_digest`]), the response records
    /// and the pad the prover committed.
    pub commitment: Option<([u8; 32], Vec<Vec<u8>>, Vec<u8>)>,
    /// The seat's masked share, once released.
    pub release: Option<Vec<u8>>,
}

/// The verdicts a [`LedgerSeat`] sends.
pub const LEDGER_VERDICTS: &[Verdict] = &[
    Verdict { name: "context not open", why: "the ledger serves no session for this context" },
    Verdict { name: "admission not proven", why: "the admission block is not the ledger's for this context and session" },
    Verdict { name: "prover not listed", why: "the seat serves deferred sessions to listed provers only" },
];

fn statement_digest(message: &[u8]) -> Result<[u8; 32]> {
    crate::quorum::statement_digest(message).ok_or(MpcError::Malformed("statement message"))
}

impl Ledger {
    #[must_use]
    pub fn new(wait: Duration) -> Arc<Self> {
        Arc::new(Self { state: Mutex::default(), wait })
    }

    /// Serve sessions for `context`.
    pub fn open(&self, context: [u8; 32]) {
        self.state.lock().expect("ledger").entry(context).or_default();
    }

    /// What the ledger holds for `context`, if it serves it.
    #[must_use]
    pub fn entry(&self, context: &[u8; 32]) -> Option<Entry> {
        self.state.lock().expect("ledger").get(context).cloned()
    }

    /// The admission block of session `sid` for `context`.
    #[must_use]
    pub fn admission(context: &[u8; 32], sid: &[u8; 32]) -> [u8; 32] {
        sha3_256(&[&b"pqtlsn/ledger-admission"[..], context, sid].concat())
    }

    /// This ledger's seat, serving any prover.
    #[must_use]
    pub fn seat(self: &Arc<Self>) -> Arc<dyn DeferredSeat> {
        Arc::new(LedgerSeat { ledger: self.clone(), provers: None })
    }

    /// This ledger's prover.
    #[must_use]
    pub fn prover(self: &Arc<Self>) -> Arc<dyn DeferredProver> {
        Arc::new(LedgerProver(self.clone()))
    }
}

/// A [`Ledger`]'s seat rule.
#[derive(Debug)]
pub struct LedgerSeat {
    pub ledger: Arc<Ledger>,
    /// If set, deferred sessions (and prepared ones) are served only to these prover keys.
    pub provers: Option<Vec<[u8; 32]>>,
}

impl DeferredSeat for LedgerSeat {
    fn admit(&self, a: &Admission<'_>) -> std::result::Result<(Box<dyn SeatHold>, Option<[u8; 32]>), Verdict> {
        let context = a.cfg.context;
        if self.ledger.entry(&context).is_none() {
            return Err(LEDGER_VERDICTS[0]);
        }
        if a.proof != Ledger::admission(&context, a.sid) {
            return Err(LEDGER_VERDICTS[1]);
        }
        if self.provers.as_ref().is_some_and(|p| !p.contains(a.prover_key)) {
            return Err(LEDGER_VERDICTS[2]);
        }
        Ok((Box::new(LedgerHold { ledger: self.ledger.clone(), context, committed: None, released: false }), None))
    }

    fn prepares_for(&self, prover_key: &[u8; 32]) -> Option<bool> {
        self.provers.as_ref().map(|p| p.contains(prover_key))
    }

    fn verdicts(&self) -> &'static [Verdict] {
        LEDGER_VERDICTS
    }
}

/// One session admitted by a [`LedgerSeat`].
struct LedgerHold {
    ledger: Arc<Ledger>,
    context: [u8; 32],
    committed: Option<[u8; 32]>,
    released: bool,
}

impl SeatHold for LedgerHold {
    fn request(&mut self, _cfg: &Config, _template: &[u8; 32]) -> Result<()> {
        Ok(())
    }

    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        !records.is_empty()
    }

    fn committed(&mut self, message: &[u8]) -> Result<()> {
        let digest = statement_digest(message)?;
        let start = pqtlsn_crypto::platform::Instant::now();
        loop {
            let entry = self.ledger.entry(&self.context).ok_or(MpcError::Refused("the ledger no longer serves the context"))?;
            match entry.commitment {
                Some((d, _, _)) if d == digest => {
                    self.committed = Some(d);
                    return Ok(());
                }
                Some(_) => return Err(MpcError::Refused("another statement was committed for the context")),
                None if start.elapsed() >= self.ledger.wait => return Err(MpcError::Refused("no commitment within the wait")),
                None => pqtlsn_crypto::platform::sleep(Duration::from_millis(1)),
            }
        }
    }

    fn release(&mut self, message: &[u8], masked: &[u8]) -> Result<()> {
        if std::mem::replace(&mut self.released, true) {
            return Err(MpcError::Protocol("a seat releases once per session"));
        }
        if self.committed != Some(statement_digest(message)?) {
            return Err(MpcError::Refused("the release is for another statement than the committed one"));
        }
        let mut state = self.ledger.state.lock().expect("ledger");
        let entry = state.get_mut(&self.context).ok_or(MpcError::Refused("the ledger no longer serves the context"))?;
        if entry.release.is_some() {
            return Err(MpcError::Refused("the context already holds a release"));
        }
        entry.release = Some(masked.to_vec());
        Ok(())
    }

    fn wait(&self) -> Duration {
        self.ledger.wait
    }
}

/// A [`Ledger`]'s prover side.
#[derive(Debug)]
pub struct LedgerProver(pub Arc<Ledger>);

impl DeferredProver for LedgerProver {
    fn admission(&self, cfg: &Config, sid: &[u8; 32]) -> Result<Vec<u8>> {
        Ok(Ledger::admission(&cfg.context, sid).to_vec())
    }

    fn request(&self, _cfg: &Config, _template: &[u8; 32]) -> Result<()> {
        Ok(())
    }

    fn response_admissible(&self, records: &[Vec<u8>]) -> bool {
        !records.is_empty()
    }

    fn commit(&self, message: &[u8], records: &[Vec<u8>], pad: &[u8], salt: &[u8; 32]) -> Result<()> {
        let m = crate::quorum::SignedMessage::parse(message)?;
        if m.statement.pad_commit() != Some(crate::quorum::pad_commitment(pad, salt)) {
            return Err(MpcError::Refused("the pad does not open the statement's pad commitment"));
        }
        let digest = statement_digest(message)?;
        let mut state = self.0.state.lock().expect("ledger");
        let entry = state.get_mut(&m.statement.context).ok_or(MpcError::Refused("the ledger serves no session for this context"))?;
        match &entry.commitment {
            Some((d, _, _)) if *d != digest => Err(MpcError::Refused("the context holds another commitment")),
            // A retry of the same commit is idempotent only with the same records and pad: the
            // ledger keeps what it first committed, so a different response is a conflict, not a
            // success that left the first one in place.
            Some((_, r, p)) if r.as_slice() != records || p.as_slice() != pad => {
                Err(MpcError::Refused("the context holds this statement's commitment to other records"))
            }
            Some(_) => Ok(()),
            None => {
                entry.commitment = Some((digest, records.to_vec(), pad.to_vec()));
                Ok(())
            }
        }
    }

    fn verdicts(&self) -> &'static [Verdict] {
        LEDGER_VERDICTS
    }
}
