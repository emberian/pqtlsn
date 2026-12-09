//! Post-quantum oblivious transfer.
//!
//! * [`base`]: Masny-Rindal endemic 1-out-of-2 OT (ePrint 2019/706) instantiated with
//!   ML-KEM-1024. No elliptic curve: a recorded transcript stays private against an adversary
//!   that later breaks discrete logarithms.
//! * [`ext`]: IKNP correlated-OT extension with the KOS15 consistency check, used once per
//!   ordered pair to bootstrap [`ferret`] from the 128 base OTs.
//! * [`ferret`]: silent correlated OT (Ferret, CCS 2020) with malicious security under binary
//!   regular-noise LPN; it produces all the bulk correlations at about one bit per COT.
//!   Both extensions output the information-theoretic MAC relation `M = K xor x * Delta` over
//!   `GF(2^128)`: an authenticated bit, the building block of the MPC engine's authenticated
//!   triples and garbled circuits.
//! * [`hash`]: the tweakable correlation-robust hash both layers of the MPC engine key by wire
//!   labels and MAC keys.
//! * [`aes_hash`]: the half-gates hash from fixed-key AES (GKWY20), one AES call per hash.
//! * [`rtccr`]: the three-halves hash (Rosulek-Roy 2021): keyed AES with a universal tweak map,
//!   randomized tweakable circular correlation robust for sliced labels.

pub mod aes_hash;
pub mod base;
pub mod ext;
pub mod ferret;
pub mod hash;
pub mod rtccr;

/// Why an OT message was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OtError {
    /// A message has the wrong length or an unreduced coefficient.
    Malformed,
    /// The KOS consistency check failed: the peer's extension matrix is not a correlated OT.
    ConsistencyCheck,
}

impl core::fmt::Display for OtError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed OT message",
            Self::ConsistencyCheck => "OT extension consistency check failed",
        })
    }
}

impl std::error::Error for OtError {}
