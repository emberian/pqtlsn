//! What an attested seat's quote binds, and the measurement it carries.

use crate::quote::{td, Quote};
use crate::Sha256;

/// Domain of [`report_data`].
pub const DOMAIN: &[u8] = b"pqtlsn/seat-attest/v2";

/// The 64-byte `REPORTDATA` of a seat's quote: `SHA-256(DOMAIN ‖ program ‖ genesis ‖ jorts_pk ‖
/// link_key_hash) ‖ slot_hash`.
///
/// * `jorts_pk` is the seat's Jorts Everyday80 public key (seed ‖ root, 40 bytes), which names
///   its seat account (a key the program holds a record of is never taken by another seat).
/// * `link_key_hash` is the Keccak-256 of the seat's ML-DSA-87 link key, so a prover can tell that
///   it runs the session with the attested process, not with a host that relays to it.
/// * `program` and `genesis` confine the quote to one deployment on one cluster.
/// * `slot_hash` is the hash of a recent slot, from the cluster's `SlotHashes` sysvar. Nobody
///   knows it before that slot, so the quote was made after it; the program accepts the quote
///   only while the sysvar still holds that hash (512 slots, about 3.4 minutes). A quote taken
///   once therefore cannot be registered again later, and each registration shows a TD that held
///   the key at that time.
///
/// SHA-256 because Solana has a syscall for it. The upper half is the slot hash itself, so the
/// quote carries nothing unbound.
#[must_use]
pub fn report_data(
    sha: &impl Sha256,
    program: &[u8; 32],
    genesis: &[u8; 32],
    jorts_pk: &[u8; 40],
    link_key_hash: &[u8; 32],
    slot_hash: &[u8; 32],
) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&sha.hashv(&[DOMAIN, program, genesis, jorts_pk, link_key_hash]));
    out[32..].copy_from_slice(slot_hash);
    out
}

/// The version of [`measurement`]'s definition, recorded beside every measurement.
pub const MEASUREMENT_VERSION: u8 = 2;
/// Domain of [`measurement`].
pub const MEASUREMENT_DOMAIN: &[u8] = b"pqtlsn/measurement/v2";

/// The measurement a consumer pins: `SHA-256(MEASUREMENT_DOMAIN ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2 ‖
/// RTMR3 ‖ MRCONFIGID ‖ MROWNERCONFIG ‖ TDATTRIBUTES ‖ XFAM)`.
///
/// It is every field of the TD report that says what the TD is and how it was launched, but
/// three: `REPORTDATA` (the binding), the TCB fields (`TEE_TCB_SVN`, `MRSEAM`, `MRSIGNERSEAM`,
/// `SEAMATTRIBUTES`: checked against Intel's TCB info, and they move with every module update),
/// and `MROWNER` (below).
///
/// * MRTD (the TD's firmware) must be part of it: the firmware extends RTMR1 and RTMR2, so firmware
///   a host chose could write the expected values of those while booting other code. RTMR0 covers
///   the VM's configuration (its shape), so an accepted measurement names a firmware build, a
///   machine shape and a seat image together.
/// * RTMR3 is the register a guest extends at run time. The seat image never extends it, so it
///   is zero in a seat's quote; inside the measurement, a TD that extended it is another TD.
/// * `MRCONFIGID` and `MROWNERCONFIG` are set by the host before launch, and `TDATTRIBUTES` and
///   `XFAM` (which processor state extensions the TD may use) are the host's choice too. Version 1
///   left all four out, so one measurement covered every setting of them (review A8). They are
///   inside rather than required to be some value because the right value is the platform's (a
///   cloud's `XFAM` follows its processors): a consumer pins what the published list says.
/// * `MROWNER` is set by the host too, and Google Cloud sets a different one for every instance
///   (three instances, three values, 2026-12-10), so no published list could hold it. The TDX
///   module only reports it and the seat never reads it. It is recorded on its own
///   ([`crate::verify::Attested::mrowner`]): a label the host chose, which a host can give
///   another TD too, so not proof of one instance. The platform pin is the PPID hash.
#[must_use]
pub fn measurement(sha: &impl Sha256, q: &Quote<'_>) -> [u8; 32] {
    sha.hashv(&[
        MEASUREMENT_DOMAIN,
        q.mr(td::MRTD),
        q.mr(td::RTMR0),
        q.mr(td::RTMR1),
        q.mr(td::RTMR2),
        q.mr(td::RTMR3),
        q.mr(td::MRCONFIGID),
        q.mr(td::MROWNERCONFIG),
        q.td_attributes(),
        q.xfam(),
    ])
}
