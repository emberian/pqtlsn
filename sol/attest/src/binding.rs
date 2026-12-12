//! What an attested seat's quote binds, and the two hashes it is measured by: its image and its platform.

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

/// The version of the definitions of [`image`] and [`platform`], recorded beside them.
pub const MEASUREMENT_VERSION: u8 = 3;
/// Domain of [`image`].
pub const IMAGE_DOMAIN: &[u8] = b"pqtlsn/image/v3";
/// Domain of [`platform`].
pub const PLATFORM_DOMAIN: &[u8] = b"pqtlsn/platform/v3";

/// What the seat image is: `SHA-256(IMAGE_DOMAIN ‖ RTMR1 ‖ RTMR2 ‖ RTMR3 ‖ MRCONFIGID ‖
/// MROWNERCONFIG)`, everything the image's build fixes. It is the same on every platform, and it is
/// computed from the build alone (`seat/image/measure.py`, `eventlog.py rtmr1`).
///
/// * RTMR1 is the disk's GPT and the Authenticode hashes of the UKI and its kernel, between fixed
///   events of the firmware's boot manager (a boot option called, the separator, ExitBootServices).
/// * RTMR2 is the UKI's sections (command line, initrd).
/// * RTMR3 is the register a guest extends at run time. The seat image never extends it, so it is
///   zero in a seat's quote; a TD that extended it is another TD.
/// * `MRCONFIGID` and `MROWNERCONFIG` are set before launch, by whoever launches the TD. A seat is
///   launched with both zero, and the image says so: a launch that set them is another TD.
///
/// An image pin means nothing alone: firmware writes RTMR1 and RTMR2 while it boots, so firmware a
/// host chose could write these values while booting other code. A consumer pins an image and the
/// [`platform`]s it is accepted on together.
#[must_use]
pub fn image(sha: &impl Sha256, q: &Quote<'_>) -> [u8; 32] {
    sha.hashv(&[IMAGE_DOMAIN, q.mr(td::RTMR1), q.mr(td::RTMR2), q.mr(td::RTMR3), q.mr(td::MRCONFIGID), q.mr(td::MROWNERCONFIG)])
}

/// What the image runs on: `SHA-256(PLATFORM_DOMAIN ‖ MRTD ‖ RTMR0 ‖ TDATTRIBUTES ‖ XFAM)`, what
/// the cloud chooses and only a boot shows.
///
/// * MRTD is the TD's firmware (Google's TDVF build on GCP). The firmware extends RTMR1 and RTMR2,
///   so a platform pin is what makes an [`image`] pin mean that image ran.
/// * RTMR0 is the firmware's configuration, its Secure Boot variables, the VM's ACPI tables and
///   boot variables: the machine type and the firmware build. The ACPI tables are the host's, and
///   their AML runs in the guest kernel; RTMR0 is how a consumer knows they are the cloud's
///   ordinary ones.
/// * `TDATTRIBUTES` and `XFAM` (which processor state extensions the TD may use) are the host's
///   settings. The checker already refuses a debug TD and every attribute but a few
///   (`verify::check`); the platform pins the rest at the value the cloud uses.
///
/// Left out of both: `REPORTDATA` (the binding), the TCB fields (`TEE_TCB_SVN`, `MRSEAM`,
/// `MRSIGNERSEAM`, `SEAMATTRIBUTES`: checked against Intel's TCB info, and they move with every
/// module update), and `MROWNER`. Google Cloud sets a different `MROWNER` for every instance
/// (three instances, three values, 2026-12-10), so no published list could hold it. The TDX
/// module only reports it and the seat never reads it. It is recorded on its own
/// ([`crate::verify::Attested::mrowner`]): a label the host chose, which a host can give another TD
/// too, so not proof of one instance. The machine pin is the PPID hash.
#[must_use]
pub fn platform(sha: &impl Sha256, q: &Quote<'_>) -> [u8; 32] {
    sha.hashv(&[PLATFORM_DOMAIN, q.mr(td::MRTD), q.mr(td::RTMR0), q.td_attributes(), q.xfam()])
}
