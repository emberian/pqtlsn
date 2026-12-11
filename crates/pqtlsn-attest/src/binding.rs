//! What an attested seat's quote binds, and the measurement it carries.

use crate::quote::{td, Quote};
use crate::Sha256;

/// Domain of [`report_data`].
pub const DOMAIN: &[u8] = b"pqtlsn/seat-attest/v1";

/// The 64-byte `REPORTDATA` of a seat's quote: `SHA-256(DOMAIN ‖ program ‖ genesis ‖ jorts_pk ‖
/// link_key_hash) ‖ 0^32`.
///
/// * `jorts_pk` is the seat's Jorts Everyday80 public key (seed ‖ root, 40 bytes), which names
///   its seat account (a key the program holds a record of is never taken by another seat).
/// * `link_key_hash` is the Keccak-256 of the seat's ML-DSA-87 link key, so a prover can tell that
///   it runs the session with the attested process, not with a host that relays to it.
/// * `program` and `genesis` confine the quote to one deployment on one cluster.
///
/// SHA-256 because Solana has a syscall for it. The upper 32 bytes are zero and checked, so the
/// quote carries nothing unbound.
#[must_use]
pub fn report_data(sha: &impl Sha256, program: &[u8; 32], genesis: &[u8; 32], jorts_pk: &[u8; 40], link_key_hash: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&sha.hashv(&[DOMAIN, program, genesis, jorts_pk, link_key_hash]));
    out
}

/// The measurement a consumer pins: `SHA-256(MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` (the fold
/// `tee-verify-core` calls `folded_measurement`).
///
/// MRTD (the TD's firmware) must be part of it: the firmware extends RTMR1 and RTMR2, so firmware
/// a host chose could write the expected values of those while booting other code. RTMR0 covers
/// the VM's configuration (its shape), so an accepted measurement names a firmware build, a
/// machine shape and a seat image together. RTMR3 is left out: the guest can extend it at will.
#[must_use]
pub fn measurement(sha: &impl Sha256, q: &Quote<'_>) -> [u8; 32] {
    sha.hashv(&[q.mr(td::MRTD), q.mr(td::RTMR0), q.mr(td::RTMR1), q.mr(td::RTMR2)])
}
