//! The seam between a session and the application that defers its release.
//!
//! Under [`ReleaseOrder::Relayed`] the seats sign the statement and hand their shares to the
//! prover ([`crate::quorum`]); nothing here is used. Under deferred release
//! ([`ReleaseOrder::ChainOrdered`]) an application fixes the response commitment somewhere the
//! seat can read it, and the seat releases its share there instead: the notary knows that only as
//! three hooks, which this module names. A seat holds a [`DeferredSeat`] (one per seat process:
//! [`crate::remote::NotaryLimits::deferred`], or [`crate::session::SessionParty::set_deferred_seat`]
//! in process); the prover holds a [`DeferredProver`]. A deferred session without the one its
//! side needs is refused before any work.

use crate::error::Result;
pub use crate::quorum::ReleaseOrder;
use crate::session::Config;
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
    /// The 96 bytes the statement carries after its context (the application's binding of it).
    fn binding(&self) -> Result<[u8; 96]>;
    /// `statement` is the statement this seat computed itself and was asked to sign. Returns once
    /// the commitment to the response for exactly this statement is fixed where the application
    /// fixes it. Until it returns the seat opens no input and signs nothing.
    fn committed(&mut self, statement: &[u8]) -> Result<()>;
    /// Release `masked` (`SATS_0 xor pad`, this seat's whole share) for the commitment
    /// [`Self::committed`] saw. Returns once the application holds it. Called at most once, before
    /// the seat signs the statement.
    fn release(&mut self, statement: &[u8], masked: &[u8]) -> Result<()>;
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
    /// As [`SeatHold::binding`], for the session `cfg`.
    fn binding(&self, cfg: &Config) -> Result<[u8; 96]>;
    /// Fix the commitment to `records` for `statement` and open the pad to it; return once the
    /// seat can see it.
    fn commit(&self, statement: &[u8], records: &[Vec<u8>], pad: &[u8], salt: &[u8; 32]) -> Result<()>;
    /// The verdicts of the seats this prover's application admits at (as
    /// [`DeferredSeat::verdicts`]), for its report of a refusal.
    fn verdicts(&self) -> &'static [Verdict];
}

impl std::fmt::Debug for dyn DeferredSeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeferredSeat")
    }
}
